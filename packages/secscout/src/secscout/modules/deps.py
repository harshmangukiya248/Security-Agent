"""Dependency vulnerabilities: manifest/lockfile parsing, built-in advisory table, OSV, adapters."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tomllib
import urllib.request
from dataclasses import dataclass, field

from secscout.common import make_finding
from secscout.context import ScanContext
from secscout.models import Finding, Severity
from secscout.modules.base import ModuleOutput

MODULE = "deps"
ECO_RULE = {
    "npm": "SEC-DEP-NPM", "PyPI": "SEC-DEP-PYPI", "Go": "SEC-DEP-GO", "crates.io": "SEC-DEP-CRATES",
}  # fmt: skip
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
OSV_DETAIL_CAP = 60


@dataclass(frozen=True)
class Dep:
    eco: str
    name: str
    version: str
    source: str
    exact: bool = True


@dataclass(frozen=True)
class Advisory:
    eco: str
    name: str
    id: str
    severity: Severity
    title: str
    ranges: tuple[tuple[str, str], ...]  # (introduced, fixed)
    cwe: str | None = None


# Small offline snapshot of well-known advisories (non-exhaustive). Online scans add OSV data.
ADVISORIES: tuple[Advisory, ...] = (
    Advisory("npm", "lodash", "CVE-2020-8203", "High", "Prototype pollution in zipObjectDeep", (("0", "4.17.19"),), "CWE-1321"),
    Advisory("npm", "lodash", "CVE-2021-23337", "High", "Command injection via template", (("0", "4.17.21"),), "CWE-77"),
    Advisory("npm", "minimist", "CVE-2021-44906", "Critical", "Prototype pollution", (("0", "0.2.4"), ("1.0.0", "1.2.6")), "CWE-1321"),
    Advisory("npm", "axios", "CVE-2020-28168", "Medium", "Server-side request forgery via redirects", (("0", "0.21.1"),), "CWE-918"),
    Advisory("npm", "jsonwebtoken", "CVE-2022-23529", "High", "Insecure input validation in secretOrPublicKey", (("0", "9.0.0"),), "CWE-20"),
    Advisory("npm", "next", "CVE-2025-29927", "Critical", "Middleware authorization bypass",
             (("11.1.4", "12.3.5"), ("13.0.0", "13.5.9"), ("14.0.0", "14.2.25"), ("15.0.0", "15.2.3")), "CWE-285"),
    Advisory("npm", "express", "CVE-2024-29041", "Medium", "Open redirect in res.location/res.redirect", (("0", "4.19.2"),), "CWE-601"),
    Advisory("npm", "ws", "CVE-2024-37890", "High", "Denial of service with many headers",
             (("0", "5.2.4"), ("6.0.0", "6.2.3"), ("7.0.0", "7.5.10"), ("8.0.0", "8.17.1")), "CWE-476"),
    Advisory("npm", "ejs", "CVE-2022-29078", "Critical", "Server-side template injection", (("0", "3.1.7"),), "CWE-94"),
    Advisory("PyPI", "requests", "CVE-2018-18074", "Medium", "Authorization header leaked on redirect", (("0", "2.20.0"),), "CWE-522"),
    Advisory("PyPI", "requests", "CVE-2023-32681", "Medium", "Proxy-Authorization header leak", (("0", "2.31.0"),), "CWE-200"),
    Advisory("PyPI", "flask", "CVE-2018-1000656", "High", "Denial of service via malformed JSON", (("0", "0.12.3"),), "CWE-400"),
    Advisory("PyPI", "flask", "CVE-2023-30861", "High", "Session cookie cached by proxies", (("0", "2.2.5"), ("2.3.0", "2.3.2")), "CWE-539"),
    Advisory("PyPI", "pyyaml", "CVE-2020-14343", "Critical", "Arbitrary code execution via full_load", (("0", "5.4"),), "CWE-20"),
    Advisory("PyPI", "urllib3", "CVE-2021-33503", "High", "ReDoS in URL authority parsing", (("0", "1.26.5"),), "CWE-400"),
    Advisory("PyPI", "urllib3", "CVE-2023-43804", "Medium", "Cookie header leaked on cross-origin redirect", (("0", "1.26.17"), ("2.0.0", "2.0.6")), "CWE-200"),
    Advisory("PyPI", "jinja2", "CVE-2024-22195", "Medium", "XSS via xmlattr filter", (("0", "3.1.3"),), "CWE-79"),
    Advisory("PyPI", "django", "CVE-2022-28346", "High", "SQL injection in QuerySet.annotate/aggregate/extra",
             (("0", "2.2.28"), ("3.0", "3.2.13"), ("4.0", "4.0.4")), "CWE-89"),
    Advisory("PyPI", "pillow", "CVE-2023-4863", "High", "Heap overflow in bundled libwebp", (("0", "10.0.1"),), "CWE-787"),
    Advisory("Go", "golang.org/x/crypto", "CVE-2024-45337", "Critical", "SSH ServerConfig.PublicKeyCallback misuse", (("0", "0.31.0"),), "CWE-285"),
    Advisory("Go", "golang.org/x/net", "CVE-2023-44487", "High", "HTTP/2 rapid reset denial of service", (("0", "0.17.0"),), "CWE-400"),
)  # fmt: skip


def norm_name(eco: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name.lower()


def _vt(v: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", v.split("+")[0].split("-")[0])][:4]
    return tuple(nums + [0] * (4 - len(nums)))


def advisory_matches(adv: Advisory, version: str) -> str | None:
    """Return the fixed version if `version` is affected, else None."""
    v = _vt(version)
    for introduced, fixed in adv.ranges:
        if _vt(introduced) <= v < _vt(fixed):
            return fixed
    return None


# ---------- manifest parsing ----------


def _ver(spec: str) -> tuple[str, bool] | None:
    spec = spec.strip()
    m = re.match(r"^[v=]?(\d+(?:\.\d+){0,3}(?:[-+.][0-9A-Za-z.\-]+)?)$", spec)
    if m:
        return m.group(1), True
    m = re.match(r"^[\^~>=<\s]+v?(\d+(?:\.\d+){0,3})", spec)
    return (m.group(1), False) if m else None


def parse_package_json(rel: str, text: str) -> list[Dep]:
    data = json.loads(text)
    out: list[Dep] = []
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(key) or {}).items():
            parsed = _ver(str(spec))
            if parsed:
                out.append(Dep("npm", name, parsed[0], rel, parsed[1]))
    return out


def parse_package_lock(rel: str, text: str) -> list[Dep]:
    data = json.loads(text)
    out: list[Dep] = []
    for key, meta in (data.get("packages") or {}).items():
        if not key or not isinstance(meta, dict) or "version" not in meta:
            continue
        name = key.rsplit("node_modules/", 1)[-1]
        out.append(Dep("npm", name, str(meta["version"]), rel))

    def walk(deps: dict) -> None:
        for name, meta in deps.items():
            if isinstance(meta, dict) and "version" in meta:
                out.append(Dep("npm", name, str(meta["version"]), rel))
                walk(meta.get("dependencies") or {})

    walk(data.get("dependencies") or {})
    return out


def parse_yarn_lock(rel: str, text: str) -> list[Dep]:
    out: list[Dep] = []
    name = ""
    for line in text.splitlines():
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            head = line.rstrip(":").split(",")[0].strip().strip('"')
            name = head.rsplit("@", 1)[0] if "@" in head[1:] else head
        elif name and (m := re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)):
            out.append(Dep("npm", name, m.group(1), rel))
            name = ""
    return out


def parse_requirements(rel: str, text: str) -> list[Dep]:
    out: list[Dep] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._\-]*)(?:\[[^\]]*\])?\s*===?\s*([0-9][0-9A-Za-z.\-+]*)", line)
        if m:
            out.append(Dep("PyPI", m.group(1), m.group(2), rel))
    return out


def parse_pipfile_lock(rel: str, text: str) -> list[Dep]:
    data = json.loads(text)
    out: list[Dep] = []
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            ver = str((meta or {}).get("version", "")).lstrip("=")
            if ver:
                out.append(Dep("PyPI", name, ver, rel))
    return out


def parse_toml_lock(rel: str, text: str, eco: str) -> list[Dep]:
    data = tomllib.loads(text)
    return [
        Dep(eco, p["name"], str(p["version"]), rel)
        for p in data.get("package", [])
        if p.get("name") and p.get("version") and p.get("source", {}) != {"virtual": "."}
    ]


def parse_pyproject(rel: str, text: str) -> list[Dep]:
    data = tomllib.loads(text)
    deps = list((data.get("project") or {}).get("dependencies") or [])
    for group in ((data.get("project") or {}).get("optional-dependencies") or {}).values():
        deps += list(group)
    return parse_requirements(rel, "\n".join(str(d) for d in deps))


def parse_go_mod(rel: str, text: str) -> list[Dep]:
    return [
        Dep("Go", m.group(1), m.group(2).lstrip("v"), rel)
        for m in re.finditer(r"(?m)^\s*(?:require\s+)?([\w.\-]+\.[\w.\-/]+)\s+(v\d[\w.\-+]*)", text)
    ]


def collect(ctx: ScanContext) -> list[Dep]:
    out: list[Dep] = []
    for sf in ctx.files:
        n = sf.name.lower()
        try:
            text = ctx.text(sf)
            if n == "package.json":
                out += parse_package_json(sf.rel, text)
            elif n == "package-lock.json":
                out += parse_package_lock(sf.rel, text)
            elif n == "yarn.lock":
                out += parse_yarn_lock(sf.rel, text)
            elif n.startswith("requirements") and n.endswith(".txt"):
                out += parse_requirements(sf.rel, text)
            elif n == "pipfile.lock":
                out += parse_pipfile_lock(sf.rel, text)
            elif n in ("poetry.lock", "uv.lock"):
                out += parse_toml_lock(sf.rel, text, "PyPI")
            elif n == "pyproject.toml":
                out += parse_pyproject(sf.rel, text)
            elif n == "go.mod":
                out += parse_go_mod(sf.rel, text)
            elif n == "cargo.lock":
                out += parse_toml_lock(sf.rel, text, "crates.io")
        except (ValueError, KeyError, TypeError, tomllib.TOMLDecodeError):
            continue
    seen: set[tuple[str, str, str, str]] = set()
    unique: list[Dep] = []
    for d in out:
        key = (d.eco, norm_name(d.eco, d.name), d.version, d.source)
        if key not in seen:
            seen.add(key)
            unique.append(d)
    return unique


# ---------- findings ----------


@dataclass
class ExtVuln:
    eco: str
    name: str
    version: str
    source: str
    ids: set[str]
    severity: Severity
    title: str
    fixed: str | None = None
    exact: bool = True
    origin: str = "osv"
    cwe: str | None = None
    extra: dict = field(default_factory=dict)


def dep_finding(
    eco: str, name: str, version: str, source: str, vid: str, severity: Severity, title: str,
    fixed: str | None, exact: bool, origin: str, cwe: str | None = None,
) -> Finding:  # fmt: skip
    fix = f" Fixed in {fixed}." if fixed else ""
    return make_finding(
        module=MODULE,
        rule_id=ECO_RULE.get(eco, "SEC-DEP-OTHER"),
        severity=severity,
        title=f"{name} {version}: {title} ({vid})"[:200],
        path=source,
        description=f"{name} {version} ({eco}) is affected by {vid}: {title}.{fix} Source: {origin}.",
        evidence=f"{name}=={version}" if eco == "PyPI" else f"{name}@{version}",
        remediation=f"Upgrade {name} to {fixed} or later." if fixed else f"Upgrade or replace {name}.",
        status="confirmed" if exact else "suspected",
        confidence="high" if exact else "medium",
        cwe=cwe,
        owasp="A06:2021 Vulnerable and Outdated Components",
        discriminator=f"{eco}|{norm_name(eco, name)}|{version}|{vid}",
    )


def builtin_findings(deps: list[Dep]) -> tuple[list[Finding], dict[tuple[str, str, str], set[str]]]:
    index: dict[tuple[str, str], list[Advisory]] = {}
    for a in ADVISORIES:
        index.setdefault((a.eco, norm_name(a.eco, a.name)), []).append(a)
    findings: list[Finding] = []
    covered: dict[tuple[str, str, str], set[str]] = {}
    for d in deps:
        for adv in index.get((d.eco, norm_name(d.eco, d.name)), []):
            fixed = advisory_matches(adv, d.version)
            if fixed is None:
                continue
            findings.append(dep_finding(d.eco, d.name, d.version, d.source, adv.id, adv.severity,
                                        adv.title, fixed, d.exact, "built-in advisory table", adv.cwe))  # fmt: skip
            covered.setdefault((d.eco, norm_name(d.eco, d.name), d.version), set()).add(adv.id)
    return findings, covered


# ---------- OSV API and external tool adapters ----------


def _http_json(url: str, payload: dict | None = None, timeout: int = 10) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "secscout"},
        method="POST" if data is not None else "GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https URLs
        return json.loads(resp.read().decode("utf-8"))


_OSV_SEV: dict[str, Severity] = {"CRITICAL": "Critical", "HIGH": "High", "MODERATE": "Medium", "MEDIUM": "Medium", "LOW": "Low"}


def _osv_detail_to_vuln(dep: Dep, detail: dict) -> ExtVuln:
    sev = _OSV_SEV.get(str((detail.get("database_specific") or {}).get("severity", "")).upper(), "Medium")
    fixed = None
    for aff in detail.get("affected") or []:
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev:
                    fixed = ev["fixed"]
    title = str(detail.get("summary") or detail.get("details", "") or "known vulnerability")[:140]
    ids = {detail.get("id", "")} | set(detail.get("aliases") or [])
    return ExtVuln(dep.eco, dep.name, dep.version, dep.source, {i for i in ids if i}, sev, title,
                   fixed, dep.exact, "OSV")  # fmt: skip


def osv_query(deps: list[Dep]) -> list[ExtVuln]:
    out: list[ExtVuln] = []
    uniq = {(d.eco, d.name, d.version): d for d in deps if d.exact}
    items = list(uniq.values())
    details: dict[str, dict] = {}
    for start in range(0, len(items), 500):
        chunk = items[start : start + 500]
        resp = _http_json(
            OSV_BATCH,
            {"queries": [{"package": {"name": d.name, "ecosystem": d.eco}, "version": d.version} for d in chunk]},
        )
        for dep, res in zip(chunk, resp.get("results", []), strict=False):
            for v in (res or {}).get("vulns") or []:
                vid = v.get("id")
                if not vid:
                    continue
                if vid not in details and len(details) < OSV_DETAIL_CAP:
                    try:
                        details[vid] = _http_json(OSV_VULN + vid)
                    except OSError:
                        details[vid] = {"id": vid}
                out.append(_osv_detail_to_vuln(dep, details.get(vid, {"id": vid})))
    return out


def parse_osv_scanner(data: dict, root_rel: str = "") -> list[ExtVuln]:
    out: list[ExtVuln] = []
    for result in data.get("results") or []:
        source = str((result.get("source") or {}).get("path", "")).replace("\\", "/")
        source = source.rsplit("/", 1)[-1] if root_rel == "" and "/" in source else source
        for pkg in result.get("packages") or []:
            p = pkg.get("package") or {}
            for vuln in pkg.get("vulnerabilities") or []:
                sev = _OSV_SEV.get(str((vuln.get("database_specific") or {}).get("severity", "")).upper(), "Medium")
                ids = {vuln.get("id", "")} | set(vuln.get("aliases") or [])
                out.append(ExtVuln(str(p.get("ecosystem", "")), str(p.get("name", "")), str(p.get("version", "")),
                                   source, {i for i in ids if i}, sev,
                                   str(vuln.get("summary") or "known vulnerability")[:140], None, True,
                                   "osv-scanner"))  # fmt: skip
    return out


def parse_npm_audit(data: dict, source: str) -> list[ExtVuln]:
    sev_map: dict[str, Severity] = {"critical": "Critical", "high": "High", "moderate": "Medium", "low": "Low", "info": "Info"}
    out: list[ExtVuln] = []
    for name, meta in (data.get("vulnerabilities") or {}).items():
        via = [v for v in meta.get("via", []) if isinstance(v, dict)]
        title = str(via[0].get("title", "vulnerable dependency")) if via else "vulnerable dependency"
        ids = {str(v.get("url", "")).rsplit("/", 1)[-1] for v in via if v.get("url")} or {f"npm-audit:{name}"}
        fix = meta.get("fixAvailable")
        fixed = fix.get("version") if isinstance(fix, dict) else None
        out.append(ExtVuln("npm", name, str(meta.get("range", "")), source, ids,
                           sev_map.get(str(meta.get("severity")), "Medium"), title, fixed, False,
                           "npm audit"))  # fmt: skip
    return out


def parse_pip_audit(data: dict, source: str) -> list[ExtVuln]:
    out: list[ExtVuln] = []
    for dep in data.get("dependencies") or []:
        for v in dep.get("vulns") or []:
            ids = {v.get("id", "")} | set(v.get("aliases") or [])
            fixes = v.get("fix_versions") or []
            out.append(ExtVuln("PyPI", str(dep.get("name")), str(dep.get("version")), source,
                               {i for i in ids if i}, "Medium", str(v.get("description", "known vulnerability"))[:140],
                               fixes[0] if fixes else None, True, "pip-audit"))  # fmt: skip
    return out


def _run_json(cmd: list[str], cwd: str | None = None, timeout: int = 180) -> dict | None:
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, cwd=cwd, check=False)
        return json.loads(proc.stdout.decode("utf-8", "replace") or "null")
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def _external(ctx: ScanContext, notes: list[str]) -> list[ExtVuln] | None:
    """Run installed scanners. Returns None when none is available."""
    osv = shutil.which("osv-scanner")
    if osv:
        for args in (["scan", "source", "--format", "json", "-r"], ["--format", "json", "-r"]):
            data = _run_json([osv, *args, str(ctx.root)])
            if isinstance(data, dict) and "results" in data:
                notes.append("used osv-scanner")
                return parse_osv_scanner(data)
        notes.append("osv-scanner produced no usable output")
    out: list[ExtVuln] = []
    ran = False
    pip_audit, npm = shutil.which("pip-audit"), shutil.which("npm")
    if pip_audit:
        for sf in ctx.files:
            if sf.name.lower().startswith("requirements") and sf.name.endswith(".txt"):
                data = _run_json([pip_audit, "-r", str(sf.path), "-f", "json", "--progress-spinner", "off"])
                if isinstance(data, dict):
                    ran = True
                    out += parse_pip_audit(data, sf.rel)
    if npm:
        for sf in ctx.by_name("package-lock.json")[:5]:
            data = _run_json([npm, "audit", "--json"], cwd=str(sf.path.parent))
            if isinstance(data, dict) and "vulnerabilities" in data:
                ran = True
                out += parse_npm_audit(data, sf.rel)
    if ran:
        notes.append("used pip-audit / npm audit")
        return out
    return None


def run(ctx: ScanContext) -> ModuleOutput:
    deps = collect(ctx)
    if not deps:
        return ModuleOutput(skipped_reason="no dependency manifests or lockfiles found")
    findings, covered = builtin_findings(deps)
    notes = [f"{len(deps)} dependencies parsed"]
    ext: list[ExtVuln] | None = None
    if ctx.online:
        ext = _external(ctx, notes)
        if ext is None:
            try:
                ext = osv_query(deps)
                notes.append("queried api.osv.dev")
            except (OSError, ValueError) as exc:
                notes.append(f"OSV unreachable ({type(exc).__name__}): built-in advisory table only")
    else:
        notes.append("offline: built-in advisory table only (non-exhaustive)")
    for v in ext or []:
        if v.eco not in ECO_RULE:
            continue
        have = covered.get((v.eco, norm_name(v.eco, v.name), v.version), set())
        if v.ids & have:
            continue
        vid = sorted(v.ids)[0] if v.ids else "advisory"
        findings.append(dep_finding(v.eco, v.name, v.version, v.source, vid, v.severity, v.title,
                                    v.fixed, v.exact, v.origin, v.cwe))  # fmt: skip
    return ModuleOutput(findings=findings, notes=notes)

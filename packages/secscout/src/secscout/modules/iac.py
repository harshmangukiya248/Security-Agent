"""Infrastructure-as-code checks: Dockerfile, compose, Kubernetes, Terraform, CI workflows."""

from __future__ import annotations

import re

from secscout.common import make_finding
from secscout.context import ScanContext
from secscout.models import Finding
from secscout.modules.base import ModuleOutput
from secscout.walk import SourceFile

MODULE = "iac"
_SECRET_NAME = r"\w*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|PRIVATE_KEY|CREDENTIAL)\w*"
_ENV_INSTR = re.compile(rf"(?i)^(ENV|ARG)\s+({_SECRET_NAME})(?:=|\s+)(\S+)")
_CURL_PIPE = re.compile(r"(?i)\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b")
_VALUE_SKIP = re.compile(r"^(?:\$|\"?\$|\{\{|<|\*+$|changeme$)", re.I)


def _is_dockerfile(n: str) -> bool:
    return n == "dockerfile" or n.startswith("dockerfile.") or n.endswith(".dockerfile")


def _docker_instructions(text: str) -> list[tuple[int, str, str]]:
    out: list[tuple[int, str, str]] = []
    buf, start = "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not buf and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if not buf:
            start = i
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        parts = buf.strip().split(None, 1)
        out.append((start, parts[0].upper(), parts[1] if len(parts) > 1 else ""))
        buf = ""
    return out


def check_dockerfile(sf: SourceFile, text: str) -> list[Finding]:
    out: list[Finding] = []
    instr = _docker_instructions(text)
    stage_names: set[str] = set()
    last_from = 0
    for no, op, args in instr:
        if op == "FROM":
            last_from = no
            tokens = [t for t in args.split() if not t.startswith("--")]
            image = tokens[0] if tokens else ""
            if len(tokens) >= 3 and tokens[1].lower() == "as":
                alias = tokens[2].lower()
            else:
                alias = ""
            is_stage_ref = image.lower() in stage_names
            if alias:
                stage_names.add(alias)
            if image and image.lower() != "scratch" and not is_stage_ref and "@sha256:" not in image:
                tag = image.split(":", 1)[1] if ":" in image.rsplit("/", 1)[-1] else ""
                if tag in ("", "latest"):
                    out.append(make_finding(
                        module=MODULE, rule_id="SEC-IAC-DOCKER-LATEST", severity="Low",
                        title="Base image is not pinned to a version", path=sf.rel, line=no,
                        evidence=f"FROM {image}",
                        remediation="Pin the base image to a specific version or digest.",
                        owasp="A06:2021 Vulnerable and Outdated Components",
                    ))  # fmt: skip
        elif op == "RUN":
            if _CURL_PIPE.search(args):
                out.append(make_finding(
                    module=MODULE, rule_id="SEC-IAC-DOCKER-CURL-PIPE", severity="High",
                    title="Remote script piped into a shell during build", path=sf.rel, line=no,
                    evidence=f"RUN {args}"[:240],
                    remediation="Download, verify a checksum or signature, then run the file.",
                    cwe="CWE-494", owasp="A08:2021 Software and Data Integrity Failures",
                    status="confirmed", confidence="high",
                ))  # fmt: skip
            if re.search(r"chmod\s+(?:-\w+\s+)*0?777\b", args):
                out.append(make_finding(
                    module=MODULE, rule_id="SEC-IAC-DOCKER-CHMOD-777", severity="Medium",
                    title="World-writable permissions set in image", path=sf.rel, line=no,
                    evidence=f"RUN {args}"[:240], remediation="Grant the minimum permissions.",
                    cwe="CWE-732", owasp="A05:2021 Security Misconfiguration",
                ))  # fmt: skip
        elif op in ("ENV", "ARG"):
            m = _ENV_INSTR.match(f"{op} {args}")
            if m and len(m.group(3)) >= 4 and not _VALUE_SKIP.match(m.group(3)):
                out.append(make_finding(
                    module=MODULE, rule_id="SEC-IAC-DOCKER-ENV-SECRET",
                    severity="High" if op == "ENV" else "Medium",
                    title=f"Secret-like value baked into image via {op}", path=sf.rel, line=no,
                    evidence=f"{op} {m.group(2)}={m.group(3)}",
                    remediation="Inject secrets at runtime (orchestrator secret, build secret mount).",
                    cwe="CWE-798", owasp="A05:2021 Security Misconfiguration",
                    status="confirmed", confidence="medium",
                ))  # fmt: skip
        elif op == "ADD" and re.match(r"https?://", args):
            out.append(make_finding(
                module=MODULE, rule_id="SEC-IAC-DOCKER-ADD-URL", severity="Low",
                title="ADD fetches a remote URL", path=sf.rel, line=no, evidence=f"ADD {args}"[:240],
                remediation="Use curl/wget with checksum verification, or COPY a vetted file.",
                cwe="CWE-494",
            ))  # fmt: skip
    final = [(n, o, a) for n, o, a in instr if n >= last_from]
    users = [a.split()[0] for _, o, a in final if o == "USER" and a.split()]
    if instr and (not users or users[-1].lower() in ("root", "0", "0:0", "root:root")):
        out.append(make_finding(
            module=MODULE, rule_id="SEC-IAC-DOCKER-ROOT", severity="Medium",
            title="Container runs as root", path=sf.rel, line=last_from or None,
            evidence="no non-root USER in the final stage",
            description="The final image stage never switches to a non-root user.",
            remediation="Create an unprivileged user and add a USER instruction before CMD.",
            cwe="CWE-250", owasp="A05:2021 Security Misconfiguration",
            status="confirmed", confidence="high",
        ))  # fmt: skip
    return out


def check_compose(sf: SourceFile, text: str) -> list[Finding]:
    out: list[Finding] = []
    rules = [
        ("SEC-IAC-COMPOSE-PRIVILEGED", "High", r"^\s*privileged:\s*true\b", "Service runs privileged", "CWE-250"),
        ("SEC-IAC-COMPOSE-DOCKER-SOCK", "High", r"/var/run/docker\.sock", "Docker socket mounted into a container", "CWE-250"),
        ("SEC-IAC-COMPOSE-HOST-NET", "Medium", r"^\s*(?:network_mode|pid):\s*[\"']?host\b", "Service shares the host namespace", "CWE-250"),
        ("SEC-IAC-COMPOSE-ENV-SECRET", "Medium", rf"(?i)^\s*-?\s*{_SECRET_NAME}\s*[:=]\s*[\"']?(?![\"']?\$)[^\s\"'$]{{6,}}", "Literal secret in compose environment", "CWE-798"),
    ]  # fmt: skip
    for i, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        for rule_id, sev, pat, title, cwe in rules:
            if re.search(pat, line):
                out.append(make_finding(
                    module=MODULE, rule_id=rule_id, severity=sev, title=title,  # type: ignore[arg-type]
                    path=sf.rel, line=i, evidence=line.strip()[:240],
                    remediation="Remove the setting or scope it to the minimum needed.",
                    cwe=cwe, owasp="A05:2021 Security Misconfiguration",
                ))  # fmt: skip
    return out


_K8S_RULES = [
    ("SEC-IAC-K8S-PRIVILEGED", "High", r"^\s*privileged:\s*true\b", "Privileged container", "CWE-250"),
    ("SEC-IAC-K8S-PRIV-ESC", "Medium", r"^\s*allowPrivilegeEscalation:\s*true\b", "Privilege escalation allowed", "CWE-269"),
    ("SEC-IAC-K8S-ROOT", "Medium", r"^\s*(?:runAsUser:\s*0\b|runAsNonRoot:\s*false\b)", "Container may run as root", "CWE-250"),
    ("SEC-IAC-K8S-HOST", "Medium", r"^\s*(?:hostNetwork|hostPID|hostIPC):\s*true\b", "Pod shares host namespaces", "CWE-250"),
    ("SEC-IAC-K8S-LATEST", "Low", r"^\s*image:\s*[\"']?[^\s\"':@]+(?::latest)?[\"']?\s*$", "Image not pinned to a version", None),
]  # fmt: skip


def check_k8s(sf: SourceFile, text: str) -> list[Finding]:
    out: list[Finding] = []
    for i, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        for rule_id, sev, pat, title, cwe in _K8S_RULES:
            if re.search(pat, line):
                out.append(make_finding(
                    module=MODULE, rule_id=rule_id, severity=sev, title=title,  # type: ignore[arg-type]
                    path=sf.rel, line=i, evidence=line.strip()[:240],
                    remediation="Apply a restrictive securityContext (non-root, no privilege escalation, pinned image).",
                    cwe=cwe, owasp="A05:2021 Security Misconfiguration",
                ))  # fmt: skip
    if "securityContext" not in text:
        out.append(make_finding(
            module=MODULE, rule_id="SEC-IAC-K8S-NO-SECCTX", severity="Low",
            title="Workload defines no securityContext", path=sf.rel,
            evidence="no securityContext found in manifest",
            remediation="Set runAsNonRoot, readOnlyRootFilesystem and drop capabilities.",
            owasp="A05:2021 Security Misconfiguration",
        ))  # fmt: skip
    return out


def check_terraform(sf: SourceFile, text: str) -> list[Finding]:
    out: list[Finding] = []
    for m in re.finditer(r"cidr_blocks\s*=\s*\[[^\]]*\"0\.0\.0\.0/0\"", text):
        before = text[max(0, m.start() - 400) : m.start()]
        sev = "High" if re.search(r"\b(?:22|3389)\b", before) else "Medium"
        line = text.count("\n", 0, m.start()) + 1
        out.append(make_finding(
            module=MODULE, rule_id="SEC-IAC-TF-OPEN-CIDR", severity=sev,  # type: ignore[arg-type]
            title="Security group open to the whole internet", path=sf.rel, line=line,
            evidence=m.group(0)[:200], remediation="Restrict the CIDR to known ranges.",
            cwe="CWE-284", owasp="A05:2021 Security Misconfiguration",
        ))  # fmt: skip
    tf_rules = [
        ("SEC-IAC-TF-PUBLIC-ACL", "High", r"acl\s*=\s*\"public-read(?:-write)?\"", "Publicly readable storage ACL", "CWE-732"),
        ("SEC-IAC-TF-PUBLIC-DB", "High", r"publicly_accessible\s*=\s*true", "Database is publicly accessible", "CWE-284"),
        ("SEC-IAC-TF-UNENCRYPTED", "Medium", r"\bencrypted\s*=\s*false", "Storage encryption disabled", "CWE-311"),
    ]  # fmt: skip
    for rule_id, sev, pat, title, cwe in tf_rules:
        for m in re.finditer(pat, text):
            out.append(make_finding(
                module=MODULE, rule_id=rule_id, severity=sev, title=title,  # type: ignore[arg-type]
                path=sf.rel, line=text.count("\n", 0, m.start()) + 1, evidence=m.group(0),
                remediation="Change the setting to the secure value.", cwe=cwe,
                owasp="A05:2021 Security Misconfiguration",
            ))  # fmt: skip
    return out


_INJECT = re.compile(
    r"\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|review_comment|discussion|"
    r"head_commit|commits)[\w.\[\]*]*\.(?:title|body|message|name|label|ref|email)|head_ref)\s*\}\}"
)
_USES = re.compile(r"uses:\s*([\w.\-]+/[\w.\-/]+)@(\S+)")


def check_workflow(sf: SourceFile, text: str) -> list[Finding]:
    out: list[Finding] = []
    lines = text.splitlines()
    run_indent: int | None = None
    pwn = "pull_request_target" in text and re.search(r"github\.event\.pull_request\.head\.(?:sha|ref)", text)
    unpinned = 0
    for i, line in enumerate(lines, 1):
        indent = len(line) - len(line.lstrip())
        stripped = line.strip()
        in_run = False
        m = re.match(r"(?:-\s+)?run:\s*(.*)$", stripped)
        if m:
            rest = m.group(1).strip()
            if rest in ("|", ">", "|-", ">-", ""):
                run_indent = indent
            else:
                in_run = True
                run_indent = None
        elif run_indent is not None:
            if stripped and indent <= run_indent:
                run_indent = None
            else:
                in_run = True
        if in_run and _INJECT.search(line):
            out.append(make_finding(
                module=MODULE, rule_id="SEC-IAC-CI-SCRIPT-INJECTION", severity="High",
                title="Untrusted event data interpolated into a shell step", path=sf.rel, line=i,
                evidence=stripped[:240],
                remediation="Pass the value through an env: variable and quote it in the script.",
                cwe="CWE-78", owasp="A03:2021 Injection", confidence="high",
            ))  # fmt: skip
        u = _USES.search(line)
        if u and not re.fullmatch(r"[0-9a-f]{40}", u.group(2)) and not u.group(1).startswith("./"):
            unpinned += 1
            if unpinned <= 20:
                first_party = u.group(1).split("/")[0] in ("actions", "github")
                out.append(make_finding(
                    module=MODULE, rule_id="SEC-IAC-CI-UNPINNED", severity="Low" if first_party else "Medium",
                    title="Action not pinned to a commit SHA", path=sf.rel, line=i,
                    evidence=stripped[:240],
                    remediation="Pin third-party actions to a full commit SHA and update via Dependabot/Renovate.",
                    owasp="A08:2021 Software and Data Integrity Failures",
                ))  # fmt: skip
        if re.match(r"permissions:\s*write-all\b", stripped):
            out.append(make_finding(
                module=MODULE, rule_id="SEC-IAC-CI-PERMISSIONS", severity="Medium",
                title="Workflow token has write-all permissions", path=sf.rel, line=i,
                evidence=stripped, remediation="Grant only the scopes each job needs.",
                owasp="A05:2021 Security Misconfiguration", cwe="CWE-250",
            ))  # fmt: skip
    if pwn:
        out.append(make_finding(
            module=MODULE, rule_id="SEC-IAC-CI-PWN-REQUEST", severity="High",
            title="pull_request_target workflow checks out untrusted PR code", path=sf.rel,
            evidence="pull_request_target + github.event.pull_request.head.*",
            remediation="Do not run PR code with secrets/write token; split into untrusted and trusted workflows.",
            cwe="CWE-829", owasp="A08:2021 Software and Data Integrity Failures",
            status="confirmed", confidence="medium",
        ))  # fmt: skip
    if not re.search(r"(?m)^permissions:", text):
        out.append(make_finding(
            module=MODULE, rule_id="SEC-IAC-CI-NO-PERMISSIONS", severity="Low",
            title="Workflow does not restrict GITHUB_TOKEN permissions", path=sf.rel,
            evidence="no top-level permissions: key",
            remediation="Add `permissions: contents: read` at the top level.",
            owasp="A05:2021 Security Misconfiguration",
        ))  # fmt: skip
    return out


def run(ctx: ScanContext) -> ModuleOutput:
    findings: list[Finding] = []
    seen_any = False
    for sf in ctx.files:
        n = sf.name.lower()
        text: str | None = None
        checker = None
        if _is_dockerfile(n):
            checker = check_dockerfile
        elif re.match(r"(docker-)?compose[\w.\-]*\.ya?ml$", n):
            checker = check_compose
        elif sf.suffix == ".tf":
            checker = check_terraform
        elif sf.rel.startswith(".github/workflows/") and sf.suffix in (".yml", ".yaml"):
            checker = check_workflow
        elif sf.suffix in (".yml", ".yaml") and "kubernetes" in ctx.profile.iac:
            text = ctx.text(sf)
            if re.search(r"(?m)^kind:\s*(?:Deployment|Pod|StatefulSet|DaemonSet|Job|CronJob)\b", text):
                checker = check_k8s
        if checker:
            seen_any = True
            findings.extend(checker(sf, text if text is not None else ctx.text(sf)))
    if not seen_any:
        return ModuleOutput(skipped_reason="no Dockerfile, compose, Kubernetes, Terraform or CI files")
    return ModuleOutput(findings=findings)

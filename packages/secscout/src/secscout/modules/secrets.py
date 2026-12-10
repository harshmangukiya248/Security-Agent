"""Secrets in the working tree and in git history (regex + entropy; values never stored raw)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from secscout import gitutil
from secscout.common import is_test_path, lower_severity, make_finding, sha, shannon
from secscout.context import ScanContext
from secscout.models import Finding, Severity
from secscout.modules.base import ModuleOutput
from secscout.redact import mask_secret

MODULE = "secrets"
LOCKFILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "cargo.lock",
    "go.sum", "pipfile.lock", "composer.lock", "gemfile.lock",
}  # fmt: skip
REMEDIATION = (
    "Revoke and rotate the credential, remove it from the repository, and load it from the "
    "environment or a secret manager. If it was ever committed, purge it from git history."
)
_PLACEHOLDER_WORDS = (
    "example", "your_", "your-", "yourkey", "xxxx", "changeme", "placeholder", "dummy",
    "sample", "<", "${", "{{", "insert", "redacted", "todo",
)  # fmt: skip
_URL_PLACEHOLDERS = {"password", "pass", "secret", "user", "changeme", "pwd", "passwd", "xxx"}
_REF_START = ("process.env", "os.environ", "os.getenv", "getenv", "env(", "$", "{{", "<", "%(")


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    name: str
    regex: re.Pattern[str]
    severity: Severity
    cwe: str = "CWE-798"


SPECIFIC = (
    SecretRule("SEC-SECRET-PRIVATE-KEY", "Private key",
               re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
               "Critical", "CWE-321"),
    SecretRule("SEC-SECRET-AWS-KEY", "AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "High"),
    SecretRule("SEC-SECRET-GITHUB-TOKEN", "GitHub token",
               re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"), "High"),
    SecretRule("SEC-SECRET-SLACK-TOKEN", "Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"), "High"),
    SecretRule("SEC-SECRET-STRIPE-KEY", "Stripe live secret key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}"), "Critical"),
    SecretRule("SEC-SECRET-ANTHROPIC-KEY", "Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"), "High"),
    SecretRule("SEC-SECRET-OPENAI-KEY", "OpenAI-style API key",
               re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}"), "High"),
    SecretRule("SEC-SECRET-GOOGLE-API-KEY", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "Medium"),
    SecretRule("SEC-SECRET-TRACING-KEY", "Live tracing key", re.compile(r"\btk_live_[0-9a-fA-F]{32,}\b"), "High"),
    SecretRule("SEC-SECRET-JWT", "JSON Web Token",
               re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"), "Medium"),
)  # fmt: skip

_GENERIC = re.compile(
    r"""(?i)(?P<key>[A-Za-z0-9_.\-]{0,40}(?:api[_-]?key|apikey|secret|token|passw(?:or)?d|private[_-]?key|client[_-]?secret|access[_-]?key|auth))["']?\s*[:=]\s*(?P<q>["'])(?P<val>[^"'\s]{12,})(?P=q)"""
)
_ENV_LINE = re.compile(
    r"""^\s*(?:export\s+)?(?P<key>[A-Za-z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE|CREDENTIAL)[A-Za-z0-9_]*)\s*=\s*['"]?(?P<val>[^'"\s#]{8,})"""
)
_URL_CRED = re.compile(
    r"""\b[a-z][a-z0-9+.\-]{1,20}://[^/\s:@'"]+:(?P<val>[^/\s@'"]{3,})@[^/\s'"]+"""
)
_ENTROPY = re.compile(r"""["'](?P<val>[A-Za-z0-9+/=_\-]{40,})["']""")


@dataclass(frozen=True)
class Hit:
    rule_id: str
    name: str
    severity: Severity
    cwe: str
    line_no: int
    value: str
    line: str
    status: str = "confirmed"
    confidence: str = "high"


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    return any(w in low for w in _PLACEHOLDER_WORDS)


def _plausible_secret(val: str, min_entropy: float = 3.0) -> bool:
    if _is_placeholder(val) or val.startswith(_REF_START) or any(c in val for c in "()[]"):
        return False
    if re.fullmatch(r"[A-Z][A-Z0-9_]+", val):
        return False
    has_digit = any(c.isdigit() for c in val)
    mixed = any(c.isupper() for c in val) and any(c.islower() for c in val)
    return (has_digit or mixed) and len(set(val)) >= 5 and shannon(val) >= min_entropy


def _line_hits(name: str, line: str, line_no: int, *, is_env: bool, env_example: bool) -> list[Hit]:
    hits: list[Hit] = []
    for rule in SPECIFIC:
        for m in rule.regex.finditer(line):
            value = m.group(0)
            if rule.rule_id == "SEC-SECRET-AWS-KEY" and "EXAMPLE" in value:
                continue
            hits.append(Hit(rule.rule_id, rule.name, rule.severity, rule.cwe, line_no, value, line))
    for m in _URL_CRED.finditer(line):
        val = m.group("val")
        if val.lower() in _URL_PLACEHOLDERS or _is_placeholder(val) or val.startswith("$"):
            continue
        hits.append(Hit("SEC-SECRET-URL-CRED", "Credentials embedded in a URL", "High", "CWE-798",
                        line_no, val, line, "confirmed", "medium"))  # fmt: skip
    if hits:
        return hits
    for m in _GENERIC.finditer(line):
        val = m.group("val")
        if _plausible_secret(val):
            hits.append(Hit("SEC-SECRET-GENERIC", "Hard-coded credential assignment", "High",
                            "CWE-798", line_no, val, line, "suspected", "medium"))  # fmt: skip
    if not hits and is_env and not env_example:
        m = _ENV_LINE.match(line)
        if m and _plausible_secret(m.group("val"), 2.5):
            hits.append(Hit("SEC-SECRET-GENERIC", "Credential in env file", "High", "CWE-798",
                            line_no, m.group("val"), line, "suspected", "medium"))  # fmt: skip
    if not hits:
        m = _ENTROPY.search(line)
        if m and shannon(m.group("val")) >= 4.6 and not re.search(r"(?i)integrity|sha\d|hash|base64", line):
            hits.append(Hit("SEC-SECRET-ENTROPY", "High-entropy string", "Medium", "CWE-798",
                            line_no, m.group("val"), line, "suspected", "low"))  # fmt: skip
    return hits


def find_hits(rel: str, text: str) -> list[Hit]:
    name = rel.rsplit("/", 1)[-1].lower()
    if name in LOCKFILES or name.endswith((".min.js", ".map", ".svg", ".lock")):
        return []
    is_env = name == ".env" or name.startswith(".env.") or name.endswith(".env")
    env_example = name.endswith((".example", ".sample", ".template", ".dist", ".defaults"))
    lines = text.splitlines()
    hits: list[Hit] = []
    seen: set[tuple[str, str]] = set()
    for i, raw in enumerate(lines, 1):
        line = raw[:2000]
        for hit in _line_hits(name, line, i, is_env=is_env, env_example=env_example):
            value = hit.value
            if hit.rule_id == "SEC-SECRET-PRIVATE-KEY" and i < len(lines):
                value = lines[i][:80] or hit.value  # the first body line distinguishes keys
            key = (hit.rule_id, value)
            if key in seen:
                continue
            seen.add(key)
            hits.append(Hit(**{**hit.__dict__, "value": value}))
    return hits


def _evidence(hit: Hit) -> str:
    line = hit.line.strip()[:240]
    if hit.rule_id != "SEC-SECRET-PRIVATE-KEY" and hit.value:
        line = line.replace(hit.value, mask_secret(hit.value))
    return line


def run(ctx: ScanContext) -> ModuleOutput:
    findings: list[Finding] = []
    notes: list[str] = []
    working_hashes: set[str] = set()
    working_pem_paths: set[str] = set()
    for sf in ctx.files:
        for hit in find_hits(sf.rel, ctx.text(sf)):
            vh = sha(hit.value)
            working_hashes.add(vh)
            if hit.rule_id == "SEC-SECRET-PRIVATE-KEY":
                working_pem_paths.add(sf.rel)
            sev = hit.severity
            title = f"{hit.name} in source"
            if hit.rule_id in ("SEC-SECRET-GENERIC", "SEC-SECRET-ENTROPY") and is_test_path(sf.rel):
                sev, title = lower_severity(sev), title + " (test code)"
            findings.append(
                make_finding(
                    module=MODULE, rule_id=hit.rule_id, severity=sev, title=title, path=sf.rel,
                    line=hit.line_no,
                    description=f"A {hit.name.lower()} appears in {sf.rel}. The value is not stored in this report.",
                    evidence=_evidence(hit), remediation=REMEDIATION,
                    status=hit.status, confidence=hit.confidence,  # type: ignore[arg-type]
                    cwe=hit.cwe, owasp="A07:2021 Identification and Authentication Failures",
                    discriminator=vh,
                )
            )  # fmt: skip
    if ctx.is_git:
        findings.extend(_history(ctx, working_hashes, working_pem_paths, notes))
    else:
        notes.append("not a git repository: history scan skipped")
    return ModuleOutput(findings=findings, notes=notes)


HISTORY_CAP = 100


def _history(
    ctx: ScanContext, working_hashes: set[str], working_pem_paths: set[str], notes: list[str]
) -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()
    commits = 0
    last_commit = ""
    for commit, path, line_no, text in gitutil.history_added_lines(ctx.root):
        if commit != last_commit:
            last_commit, commits = commit, commits + 1
        name = path.rsplit("/", 1)[-1].lower()
        if name in LOCKFILES or name.endswith((".min.js", ".map", ".svg", ".lock")):
            continue
        is_env = name == ".env" or name.startswith(".env.") or name.endswith(".env")
        env_example = name.endswith((".example", ".sample", ".template", ".dist", ".defaults"))
        for hit in _line_hits(name, text[:2000], line_no, is_env=is_env, env_example=env_example):
            vh = sha(hit.value)
            if vh in working_hashes or vh in seen:
                continue
            if hit.rule_id == "SEC-SECRET-PRIVATE-KEY" and path in working_pem_paths:
                continue  # the key block is still in the tree and already reported
            seen.add(vh)
            if len(out) >= HISTORY_CAP:
                notes.append(f"history findings capped at {HISTORY_CAP}")
                return out
            sev: Severity = "Critical" if hit.rule_id == "SEC-SECRET-PRIVATE-KEY" else "High"
            out.append(
                make_finding(
                    module=MODULE, rule_id="SEC-SECRET-HISTORY", severity=sev,
                    title=f"{hit.name} found in git history (commit {commit[:8]})", path=path,
                    line=line_no,
                    description=(
                        f"A {hit.name.lower()} was committed in {commit[:8]} and removed from the "
                        "working tree, but it is still readable in git history."
                    ),
                    evidence=_evidence(hit),
                    remediation=REMEDIATION + " Rewriting history (git filter-repo) is not enough on its own: rotate first.",
                    status="confirmed", confidence="high", cwe=hit.cwe,
                    owasp="A07:2021 Identification and Authentication Failures",
                    discriminator=vh,
                )
            )  # fmt: skip
    if commits >= 500:
        notes.append("history scan limited to the most recent 500 commits")
    return out

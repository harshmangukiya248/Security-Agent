"""Static code checks: built-in line rules plus an optional semgrep adapter."""

from __future__ import annotations

import json
import re
import shutil
import subprocess

from secscout.common import (
    LineRule,
    apply_line_rules,
    code_files,
    make_finding,
    normalise_snippet,
)
from secscout.context import ScanContext
from secscout.models import Finding, Severity
from secscout.modules.base import ModuleOutput
from secscout.redact import redact_text

MODULE = "sast"
PY = frozenset({"py"})
JS = frozenset({"js"})

_SQL_INTERP = (
    r"(?i)^(?=.*\b(?:select\b.+?\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b)"
    r"""(?=.*(?:\bf["']|\.format\(|["']\s*%\s*[\w(]|["']\s*\+|\+\s*["']|\$\{)).*$"""
)

RULES: list[LineRule] = [
    LineRule("SEC-SAST-SQLI", "SQL built with string interpolation", "High", re.compile(_SQL_INTERP),
             None, "CWE-89", "A03:2021 Injection",
             "Use parameterized queries or prepared statements; never format input into SQL."),
    LineRule("SEC-SAST-EVAL", "Dynamic code execution (eval/exec)", "High",
             re.compile(r"(?<![\w.])(?:eval|exec)\s*\("), PY, "CWE-95", "A03:2021 Injection",
             "Remove eval/exec; use ast.literal_eval, a parser or an explicit dispatch table.",
             exclude=re.compile(r"\bdef\s+(?:eval|exec)\b")),
    LineRule("SEC-SAST-EVAL", "Dynamic code execution (eval/new Function)", "High",
             re.compile(r"\beval\s*\(|\bnew\s+Function\s*\("), JS, "CWE-95", "A03:2021 Injection",
             "Remove eval/new Function; parse data with JSON.parse or use a lookup table."),
    LineRule("SEC-SAST-SHELL", "Shell command execution", "High",
             re.compile(r"\bsubprocess\.\w+\([^)]*shell\s*=\s*True|\bos\.(?:system|popen)\("), PY,
             "CWE-78", "A03:2021 Injection",
             "Pass an argument list without shell=True and validate every argument."),
    LineRule("SEC-SAST-SHELL", "Shell command built from a string", "High",
             re.compile(r"\b(?:child_process\.)?exec(?:Sync)?\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|\w+\s*\+)"),
             JS, "CWE-78", "A03:2021 Injection",
             "Use execFile/spawn with an argument array instead of building a shell string."),
    LineRule("SEC-SAST-WEAK-HASH", "Weak hash algorithm (MD5/SHA-1)", "Medium",
             re.compile(r"""hashlib\.(?:md5|sha1)\(|createHash\(\s*["'](?:md5|sha1)["']|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|\bmd5\s*\("""),
             None, "CWE-328", "A02:2021 Cryptographic Failures",
             "Use SHA-256+ for integrity, and argon2id/bcrypt/scrypt for passwords.",
             exclude=re.compile(r"usedforsecurity\s*=\s*False"),
             bump_pattern=re.compile(r"(?i)passw"), bump_severity="High"),
    LineRule("SEC-SAST-DESERIALIZE", "Unsafe deserialization", "High",
             re.compile(r"\b(?:pickle|cPickle|dill|shelve)\.loads?\(|\bmarshal\.loads?\(|\byaml\.(?:load|unsafe_load)\((?!.*Loader\s*=\s*(?:yaml\.)?C?SafeLoader)"),
             PY, "CWE-502", "A08:2021 Software and Data Integrity Failures",
             "Use yaml.safe_load / JSON; never unpickle data from outside your trust boundary."),
    LineRule("SEC-SAST-TLS-VERIFY", "TLS certificate verification disabled", "High",
             re.compile(r"\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0|_create_unverified_context|InsecureSkipVerify\s*:\s*true|\bCERT_NONE\b"),
             None, "CWE-295", "A02:2021 Cryptographic Failures",
             "Keep verification on; trust a private CA by configuring it instead of disabling checks."),
    LineRule("SEC-SAST-CORS", "Wildcard CORS", "Medium",
             re.compile(r"""Access-Control-Allow-Origin["']?\]?\s*[:=,]\s*["']\*["']|allow_origins\s*=\s*\[\s*["']\*["']|\bcors\(\s*\)|origin\s*:\s*["']\*["']"""),
             None, "CWE-942", "A05:2021 Security Misconfiguration",
             "Allow only the specific origins that need access."),
    LineRule("SEC-SAST-DEBUG", "Debug mode enabled", "Medium",
             re.compile(r"\.run\([^)]*debug\s*=\s*True"), PY, "CWE-489",
             "A05:2021 Security Misconfiguration", "Never run the debugger in production."),
    LineRule("SEC-SAST-XSS", "Unescaped HTML sink", "Medium",
             re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\{|\.innerHTML\s*=(?!=)|document\.write\(|\bv-html\b"),
             JS, "CWE-79", "A03:2021 Injection",
             "Render text, not HTML; if HTML is required sanitize it (for example with DOMPurify)."),
    LineRule("SEC-SAST-WEAK-RANDOM", "Non-cryptographic randomness for a secret", "Medium",
             re.compile(r"(?i)(?=.*(?:token|secret|passw|nonce|session|csrf|otp|api[_-]?key))(?=.*(?:Math\.random\(|\brandom\.(?:random|randint|choice|choices|randrange)\())"),
             None, "CWE-338", "A02:2021 Cryptographic Failures",
             "Use secrets.token_urlsafe (Python) or crypto.randomBytes (Node)."),
    LineRule("SEC-SAST-JWT", "JWT signature or expiry not enforced", "High",
             re.compile(r"""algorithms?\s*[:=]\s*\[\s*["']none["']|verify_signature["']?\s*[:=]\s*False|ignoreExpiration\s*:\s*true"""),
             None, "CWE-347", "A07:2021 Identification and Authentication Failures",
             "Verify signature and expiry with a pinned algorithm list."),
]  # fmt: skip

_SEMGREP_SEV: dict[str, Severity] = {"ERROR": "High", "WARNING": "Medium", "INFO": "Low"}
SEMGREP_CAP = 200


def parse_semgrep(data: dict) -> list[Finding]:
    out: list[Finding] = []
    for r in (data.get("results") or [])[:SEMGREP_CAP]:
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        cwe = meta.get("cwe")
        if isinstance(cwe, list):
            cwe = str(cwe[0]) if cwe else None
        owasp = meta.get("owasp")
        if isinstance(owasp, list):
            owasp = ", ".join(map(str, owasp))
        check = str(r.get("check_id", "rule")).rsplit(".", 1)[-1]
        snippet = normalise_snippet(str(extra.get("lines", "")))[:240]
        out.append(
            make_finding(
                module=MODULE,
                rule_id=f"SEC-SAST-SEMGREP-{check}"[:80],
                severity=_SEMGREP_SEV.get(str(extra.get("severity", "")).upper(), "Medium"),
                title=str(extra.get("message", check))[:160],
                path=str(r.get("path", "")).replace("\\", "/"),
                line=(r.get("start") or {}).get("line"),
                description=str(extra.get("message", ""))[:600],
                evidence=redact_text(snippet),
                remediation="See the semgrep rule documentation for the recommended fix.",
                confidence="medium",
                cwe=cwe,
                owasp=owasp,
            )
        )
    return out


def _semgrep(ctx: ScanContext, notes: list[str]) -> list[Finding]:
    exe = shutil.which("semgrep")
    if not exe:
        notes.append("semgrep not installed: using built-in rules only")
        return []
    if not ctx.online:
        notes.append("semgrep needs to download rules: skipped in offline mode")
        return []
    try:
        proc = subprocess.run(
            [exe, "--config", "auto", "--json", "--quiet", "--metrics=off", str(ctx.root)],
            capture_output=True, timeout=300, check=False,
        )  # fmt: skip
        return parse_semgrep(json.loads(proc.stdout.decode("utf-8", "replace") or "{}"))
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        notes.append(f"semgrep failed ({type(exc).__name__}); built-in rules only")
        return []


def run(ctx: ScanContext) -> ModuleOutput:
    findings: list[Finding] = []
    notes: list[str] = []
    for sf in code_files(ctx):
        findings.extend(apply_line_rules(MODULE, sf, ctx.text(sf), RULES))
    findings.extend(_semgrep(ctx, notes))
    return ModuleOutput(findings=findings, notes=notes)

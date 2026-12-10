"""Static checks for LLM-using applications (OWASP Top 10 for LLM Applications, 2025 numbering)."""

from __future__ import annotations

import re

from secscout.common import EXT_LANG, LLM_IMPORT_RE, make_finding
from secscout.context import ScanContext
from secscout.models import Finding
from secscout.modules.base import ModuleOutput

MODULE = "llm"
_PROMPTISH = re.compile(r"(?i)\b(?:prompt|system_prompt|messages?|instructions?|content)\b")
_USER_NAMES = r"(?:user|input|query|question|message|request|req|body|text|comment|document|doc|prompt)"
_INTERP_USER = re.compile(
    rf"""(?x)(?:
        \bf["'][^\n]*\{{[^}}]*\b{_USER_NAMES}\w*[^}}]*\}}
      | ["']\s*\+\s*\w*{_USER_NAMES}\w*
      | \.format\([^)]*\b{_USER_NAMES}
      | `[^`\n]*\$\{{[^}}]*{_USER_NAMES}[^}}]*\}}[^`\n]*`
    )"""
)
_EXEC_SINK = re.compile(
    r"(?<![\w.])(?:eval|exec)\s*\(|\bos\.(?:system|popen)\(|\bsubprocess\.\w+\(|\bchild_process\b"
    r"|\bexecSync\(|\bnew\s+Function\s*\("
)
_OUTPUT_NAMES = re.compile(
    r"(?i)\b(?:text|response|resp|completion|output|answer|result|reply|content|message|generated|llm_out)\b"
)
_AGENCY = re.compile(
    r"bypassPermissions|dangerously[_-]?skip[_-]?permissions|allow_dangerous_(?:code|requests)\s*=\s*True|allowDangerous(?:Code|Requests)"
)
_SECRET_IN_PROMPT = re.compile(
    r"(?i)\{[^}]*(?:os\.environ|process\.env|\bapi_key\b|\bpassword\b|\bsecret\b|\btoken\b)[^}]*\}"
)
_CALL = re.compile(r"\b(?:messages|chat\.completions|responses)\.create\(|\.generate_content\(")
_LIMIT = re.compile(r"max_tokens|max_output_tokens|max_completion_tokens|maxOutputTokens|max_tokens_to_sample")
_FSTRING = re.compile(r"""\bf["']|`[^`]*\$\{""")


def _f(rule: str, sev: str, title: str, sf_rel: str, line: int, ev: str, owasp: str, fix: str,
       cwe: str | None = None, desc: str = "") -> Finding:  # fmt: skip
    return make_finding(
        module=MODULE, rule_id=rule, severity=sev, title=title, path=sf_rel, line=line,  # type: ignore[arg-type]
        evidence=ev[:240], owasp=owasp, remediation=fix, cwe=cwe, description=desc,
        confidence="medium",
    )


def run(ctx: ScanContext) -> ModuleOutput:
    if not ctx.profile.llm_usage:
        return ModuleOutput(skipped_reason="no LLM usage detected in dependencies or imports")
    findings: list[Finding] = []
    for sf in ctx.files:
        lang = EXT_LANG.get(sf.suffix)
        if lang not in ("py", "js"):
            continue
        text = ctx.text(sf)
        lines = text.splitlines()
        # Agency flags apply anywhere; the other checks need the file to use an LLM library.
        for i, line in enumerate(lines, 1):
            if _AGENCY.search(line) and not line.strip().startswith(("#", "//")):
                findings.append(_f("SEC-LLM-EXCESSIVE-AGENCY", "Medium", "Agent permissions weakened",
                                   sf.rel, i, line.strip(), "LLM06:2025 Excessive Agency",
                                   "Grant the narrowest tools and require approval for destructive actions.",
                                   "CWE-250"))  # fmt: skip
        if not LLM_IMPORT_RE.search(text):
            continue
        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//")):
                continue
            if _PROMPTISH.search(line) and _INTERP_USER.search(line):
                findings.append(_f("SEC-LLM-PROMPT-CONCAT", "Medium", "User input concatenated into a prompt",
                                   sf.rel, i, stripped, "LLM01:2025 Prompt Injection",
                                   "Keep instructions and untrusted input in separate messages, delimit and validate the input, and limit what the model can do with it.",
                                   "CWE-77"))  # fmt: skip
            if _EXEC_SINK.search(line) and _OUTPUT_NAMES.search(line):
                findings.append(_f("SEC-LLM-OUTPUT-EXEC", "High", "Model output reaches a code or command sink",
                                   sf.rel, i, stripped, "LLM05:2025 Improper Output Handling",
                                   "Never execute model output. Parse it into a validated schema and dispatch to an allow-listed function.",
                                   "CWE-94", "Output from the model is passed to an execution function; a prompt injection becomes code execution."))  # fmt: skip
            if _PROMPTISH.search(line) and _FSTRING.search(line) and _SECRET_IN_PROMPT.search(line):
                findings.append(_f("SEC-LLM-SECRET-IN-PROMPT", "Medium", "Secret-like value interpolated into a prompt",
                                   sf.rel, i, stripped, "LLM02:2025 Sensitive Information Disclosure",
                                   "Never place credentials in prompts; the model can repeat them.", "CWE-200"))  # fmt: skip
            if _CALL.search(line):
                window = "\n".join(lines[i - 1 : i + 14])
                if not _LIMIT.search(window):
                    findings.append(_f("SEC-LLM-NO-LIMITS", "Low", "Model call without an output token limit",
                                       sf.rel, i, stripped, "LLM10:2025 Unbounded Consumption",
                                       "Set max_tokens and add per-user rate and budget limits.", "CWE-770"))  # fmt: skip
    return ModuleOutput(findings=findings)

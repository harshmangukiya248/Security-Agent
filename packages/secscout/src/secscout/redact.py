"""Secret redaction. Used on every Finding field and importable for trace redaction.

`redact_text` is idempotent: running it on its own output changes nothing.
"""

from __future__ import annotations

import re

_PLACEHOLDER = re.compile(
    r"^(?:\*+|\$\{?\w*\}?|\{\{.*|<.*>|\[REDACTED.*|process\.env.*|os\.environ.*|os\.getenv.*"
    r"|getenv.*|env\(.*|None|null|undefined|true|false|Bearer|Basic|Token)$",
    re.IGNORECASE,
)

_PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?"
    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.DOTALL,
)

_TOKEN_PATTERNS = tuple(
    re.compile(p)
    for p in (
        r"\bsk-ant-[A-Za-z0-9_\-]{20,}",
        r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}",
        r"\b(?:sk|rk|pk)_live_[A-Za-z0-9]{16,}",
        r"\btk_(?:live|test)_[A-Za-z0-9]{16,}",
        r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        r"\bgh[pousr]_[A-Za-z0-9]{30,}",
        r"\bgithub_pat_[A-Za-z0-9_]{20,}",
        r"\bxox[abprs]-[A-Za-z0-9\-]{10,}",
        r"\bAIza[0-9A-Za-z_\-]{35}",
        r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}",
    )
)

_BEARER = re.compile(r"\bBearer\s+([A-Za-z0-9._~+/=\-]{16,})", re.IGNORECASE)

_ASSIGN = re.compile(
    r"(?P<key>\b[A-Za-z0-9_.\-]{0,40}?(?:password|passwd|secret|api[_-]?key|apikey|access[_-]?key"
    r"|private[_-]?key|client[_-]?secret|auth[_-]?token|authorization|token)\b)"
    r"(?P<sep>[\"']?\s*[:=]\s*[\"']?)(?P<val>[^\s\"',;]{4,})",
    re.IGNORECASE,
)


def mask_secret(value: str) -> str:
    """Mask a secret: short values fully, long ones keep first 4 and last 2 characters."""
    n = len(value)
    if n < 12:
        return "*" * n
    return value[:4] + "*" * (n - 6) + value[-2:]


def _assign_repl(m: re.Match[str]) -> str:
    val = m.group("val")
    if _PLACEHOLDER.match(val):
        return m.group(0)
    return m.group("key") + m.group("sep") + mask_secret(val)


def _bearer_repl(m: re.Match[str]) -> str:
    prefix = m.group(0)[: m.start(1) - m.start(0)]
    return prefix + mask_secret(m.group(1))


def redact_text(text: str) -> str:
    """Replace secrets in `text` with masked forms. Safe to call repeatedly."""
    if not text:
        return text
    text = _PEM.sub("[REDACTED PRIVATE KEY]", text)
    for pattern in _TOKEN_PATTERNS:
        text = pattern.sub(lambda m: mask_secret(m.group(0)), text)
    text = _BEARER.sub(_bearer_repl, text)
    return _ASSIGN.sub(_assign_repl, text)

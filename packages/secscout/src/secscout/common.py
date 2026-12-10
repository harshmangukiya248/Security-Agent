"""Helpers shared by modules: finding construction, line rules, language mapping."""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from secscout.context import ScanContext
from secscout.models import SEVERITIES, Confidence, Finding, Severity, Status
from secscout.walk import SourceFile

EXT_LANG = {
    ".py": "py", ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js",
    ".go": "go", ".java": "java", ".kt": "java", ".rb": "rb", ".php": "php", ".cs": "cs",
}  # fmt: skip

LLM_IMPORT_RE = re.compile(
    r"""(?mx)^\s*(?:import|from|(?:const|let|var)\s+[\w{},\s*]+\s*=\s*require\()\s*["']?
        (?:anthropic|openai|langchain\w*|litellm|ollama|claude_agent_sdk|google\.generativeai
        |google\.genai|cohere|mistralai|groq|@anthropic-ai/|@ai-sdk/|@langchain/)"""
)

_TEST_DIRS = {"tests", "test", "__tests__", "fixtures", "e2e", "spec", "testdata"}


def sha(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8", "replace")).hexdigest()[:16]


def normalise_snippet(text: str) -> str:
    """Collapse whitespace so reformatting does not change a fingerprint."""
    return " ".join(text.split())


def is_test_path(rel: str) -> bool:
    parts = rel.lower().split("/")
    name = parts[-1]
    return (
        any(p in _TEST_DIRS for p in parts[:-1])
        or name.startswith("test_")
        or ".test." in name
        or ".spec." in name
        or name.endswith("_test.py")
    )


def lower_severity(sev: Severity) -> Severity:
    i = SEVERITIES.index(sev)
    return SEVERITIES[min(i + 1, len(SEVERITIES) - 1)]  # type: ignore[return-value]


def shannon(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def make_finding(
    *,
    module: str,
    rule_id: str,
    severity: Severity,
    title: str,
    path: str,
    line: int | None = None,
    description: str = "",
    evidence: str = "",
    remediation: str = "",
    status: Status = "suspected",
    confidence: Confidence = "medium",
    cwe: str | None = None,
    owasp: str | None = None,
    reproduction: str | None = None,
    discriminator: str | None = None,
) -> Finding:
    """Build a Finding. The fingerprint uses (rule, path, normalised snippet), never the line."""
    target = f"{path}:{line}" if line else path
    snippet = discriminator if discriminator is not None else normalise_snippet(evidence)
    return Finding(
        module=module,
        rule_id=rule_id,
        severity=severity,
        title=title,
        description=description,
        evidence=evidence[:300],
        remediation=remediation,
        target=target,
        status=status,
        confidence=confidence,
        cwe=cwe,
        owasp=owasp,
        reproduction=reproduction,
        fingerprint=sha(rule_id, path, snippet),
    )


@dataclass(frozen=True)
class LineRule:
    rule_id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    langs: frozenset[str] | None
    cwe: str | None
    owasp: str | None
    remediation: str
    exclude: re.Pattern[str] | None = None
    bump_pattern: re.Pattern[str] | None = None
    bump_severity: Severity | None = None
    confidence: Confidence = "medium"
    status: Status = "suspected"
    description: str = ""


def is_comment(stripped: str) -> bool:
    return stripped.startswith(("#", "//", "/*", "*", "--"))


def apply_line_rules(
    module: str,
    sf: SourceFile,
    text: str,
    rules: list[LineRule],
    *,
    max_per_rule: int = 25,
) -> Iterator[Finding]:
    lang = EXT_LANG.get(sf.suffix)
    counts: dict[str, int] = {}
    test_code = is_test_path(sf.rel)
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) > 1000:
            continue  # minified or generated
        stripped = line.strip()
        if not stripped or is_comment(stripped):
            continue
        for rule in rules:
            if rule.langs is not None and lang not in rule.langs:
                continue
            if not rule.pattern.search(line):
                continue
            if rule.exclude and rule.exclude.search(line):
                continue
            if counts.get(rule.rule_id, 0) >= max_per_rule:
                continue
            counts[rule.rule_id] = counts.get(rule.rule_id, 0) + 1
            sev = rule.severity
            if rule.bump_pattern and rule.bump_severity and rule.bump_pattern.search(line):
                sev = rule.bump_severity
            title = rule.title
            if test_code:
                sev = lower_severity(sev)
                title += " (test code)"
            yield make_finding(
                module=module,
                rule_id=rule.rule_id,
                severity=sev,
                title=title,
                path=sf.rel,
                line=i,
                description=rule.description,
                evidence=stripped[:240],
                remediation=rule.remediation,
                status=rule.status,
                confidence=rule.confidence,
                cwe=rule.cwe,
                owasp=rule.owasp,
            )


def code_files(ctx: ScanContext) -> Iterator[SourceFile]:
    return ctx.select(lambda f: f.suffix in EXT_LANG)


Predicate = Callable[[SourceFile], bool]

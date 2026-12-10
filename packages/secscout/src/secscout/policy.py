"""Gate policy and suppressions (.secscout.yml)."""

from __future__ import annotations

import datetime as dt
import fnmatch
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from secscout.models import SEVERITIES, Finding, GateResult


@dataclass
class Suppression:
    reason: str = ""
    owner: str = ""
    expires: dt.date | None = None
    fingerprint: str | None = None
    rule_id: str | None = None
    path: str | None = None  # glob, used with rule_id

    def problem(self, today: dt.date) -> str | None:
        if not self.reason.strip():
            return "missing reason"
        if not self.owner.strip():
            return "missing owner"
        if self.expires is None:
            return "missing or invalid expires (YYYY-MM-DD)"
        if self.expires < today:
            return f"expired on {self.expires.isoformat()}"
        if not (self.fingerprint or self.rule_id):
            return "needs a fingerprint or rule_id"
        return None

    def matches(self, f: Finding) -> bool:
        if self.fingerprint:
            return f.fingerprint == self.fingerprint
        if self.rule_id and f.rule_id == self.rule_id:
            return self.path is None or fnmatch.fnmatch(f.path, self.path)
        return False


@dataclass
class Policy:
    fail_on: list[str] = field(default_factory=lambda: ["Critical", "High"])
    suppressions: list[Suppression] = field(default_factory=list)

    def apply(
        self, findings: list[Finding], today: dt.date | None = None
    ) -> tuple[list[Finding], list[Finding], list[str]]:
        today = today or dt.datetime.now(dt.UTC).date()
        warnings: list[str] = []
        active: list[Suppression] = []
        for i, s in enumerate(self.suppressions, 1):
            problem = s.problem(today)
            if problem:
                label = s.fingerprint or s.rule_id or f"#{i}"
                warnings.append(f"suppression {label} ignored: {problem}")
            else:
                active.append(s)
        kept: list[Finding] = []
        suppressed: list[Finding] = []
        for f in findings:
            (suppressed if any(s.matches(f) for s in active) else kept).append(f)
        return kept, suppressed, warnings

    def evaluate(self, findings: list[Finding]) -> GateResult:
        reasons: list[str] = []
        for sev in SEVERITIES:
            if sev not in self.fail_on:
                continue
            n = sum(1 for f in findings if f.severity == sev and f.status != "not_reproducible")
            if n:
                reasons.append(f"{n} {sev} finding(s)")
        return GateResult(passed=not reasons, reasons=reasons)


def _parse_date(value: Any) -> dt.date | None:
    if isinstance(value, dt.datetime):
        return value.date()
    if isinstance(value, dt.date):
        return value
    if isinstance(value, str):
        try:
            return dt.date.fromisoformat(value.strip())
        except ValueError:
            return None
    return None


def load_policy(path: str | Path | None) -> Policy:
    if path is None:
        return Policy()
    p = Path(path)
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError(f"cannot read policy {p}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"policy {p} must be a mapping")
    fail_on = raw.get("fail_on", ["Critical", "High"])
    if not isinstance(fail_on, list) or any(s not in SEVERITIES for s in fail_on):
        raise ValueError(f"policy fail_on must be a list of {list(SEVERITIES)}")
    sups: list[Suppression] = []
    for item in raw.get("suppressions") or []:
        if not isinstance(item, dict):
            raise ValueError("each suppression must be a mapping")
        sups.append(
            Suppression(
                reason=str(item.get("reason") or ""),
                owner=str(item.get("owner") or ""),
                expires=_parse_date(item.get("expires")),
                fingerprint=item.get("fingerprint"),
                rule_id=item.get("rule_id"),
                path=item.get("path"),
            )
        )
    return Policy(fail_on=list(fail_on), suppressions=sups)

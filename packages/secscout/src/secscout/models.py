"""Pydantic models shared by every module, the CLI and the crew."""

from __future__ import annotations

import datetime as dt
from typing import Literal

from pydantic import BaseModel, Field, computed_field, field_validator

from secscout.redact import redact_text

Severity = Literal["Critical", "High", "Medium", "Low", "Info"]
SEVERITIES: tuple[str, ...] = ("Critical", "High", "Medium", "Low", "Info")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}  # lower number = worse
Status = Literal["confirmed", "suspected", "not_reproducible"]
Confidence = Literal["high", "medium", "low"]


class Finding(BaseModel):
    """One security finding. Text fields are always redacted on construction."""

    id: str = ""
    module: str
    rule_id: str
    severity: Severity
    title: str
    description: str = ""
    evidence: str = ""
    remediation: str = ""
    target: str = ""
    status: Status = "suspected"
    confidence: Confidence = "medium"
    cwe: str | None = None
    owasp: str | None = None
    reproduction: str | None = None
    # Stable across edits: sha256(rule_id, relative path, normalised snippet or secret hash).
    # Never derived from line numbers.
    fingerprint: str = ""

    @field_validator(
        "title", "description", "evidence", "remediation", "reproduction", mode="after"
    )
    @classmethod
    def _redact(cls, value: str | None) -> str | None:
        return redact_text(value) if isinstance(value, str) else value

    @property
    def path(self) -> str:
        """Path part of `target` (without a trailing :line)."""
        head, sep, tail = self.target.rpartition(":")
        return head if sep and tail.isdigit() else self.target


class GateResult(BaseModel):
    passed: bool = True
    reasons: list[str] = Field(default_factory=list)


class ModuleResult(BaseModel):
    module: str
    ran: bool = True
    skipped_reason: str | None = None
    errored: bool = False
    error: str | None = None
    notes: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    duration_ms: int = 0


class ProjectProfile(BaseModel):
    languages: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)
    package_managers: list[str] = Field(default_factory=list)
    containers: list[str] = Field(default_factory=list)
    iac: list[str] = Field(default_factory=list)
    ci: list[str] = Field(default_factory=list)
    openapi: list[str] = Field(default_factory=list)
    datastores: list[str] = Field(default_factory=list)
    auth_libs: list[str] = Field(default_factory=list)
    llm_usage: bool = False
    llm_libs: list[str] = Field(default_factory=list)
    public_exposure: bool = False
    file_count: int = 0
    profiles: list[str] = Field(default_factory=list)


class ScanReport(BaseModel):
    target: str
    started_at: dt.datetime
    finished_at: dt.datetime
    profile: ProjectProfile
    modules: list[ModuleResult] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)  # unsuppressed
    suppressed: list[Finding] = Field(default_factory=list)
    counts: dict[str, int] = Field(default_factory=dict)
    gate: GateResult = Field(default_factory=GateResult)
    incomplete: bool = False
    notes: list[str] = Field(default_factory=list)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def exit_code(self) -> int:
        """0 clean, 1 gate failed, 2 incomplete (a module crashed)."""
        if self.incomplete:
            return 2
        return 0 if self.gate.passed else 1

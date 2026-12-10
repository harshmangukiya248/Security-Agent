"""Module contract: a module is `run(ctx) -> ModuleOutput`."""

from __future__ import annotations

from dataclasses import dataclass, field

from secscout.models import Finding


@dataclass
class ModuleOutput:
    findings: list[Finding] = field(default_factory=list)
    skipped_reason: str | None = None  # a known missing prerequisite (not a crash)
    notes: list[str] = field(default_factory=list)

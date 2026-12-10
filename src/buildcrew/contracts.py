"""Typed handoff contracts. Every stage exchanges validated JSON, never free chat."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field


def utcnow() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class TaskSpec(BaseModel):
    title: str
    goal: str
    acceptance_criteria: list[str] = Field(min_length=1)
    constraints: list[str] = Field(default_factory=list)
    notes: str = ""

    @classmethod
    def from_file(cls, path: str | Path) -> TaskSpec:
        p = Path(path)
        text = p.read_text(encoding="utf-8")
        if p.suffix.lower() in {".yaml", ".yml"}:
            return cls.model_validate(yaml.safe_load(text))
        return cls.from_markdown(text, fallback_title=p.stem)

    @classmethod
    def from_markdown(cls, text: str, fallback_title: str = "task") -> TaskSpec:
        """Parse `# Title`, `## Goal`, `## Acceptance criteria`, `## Constraints`, `## Notes`."""
        sections: dict[str, list[str]] = {}
        title, current = fallback_title, "goal"
        for line in text.splitlines():
            if m := re.match(r"^#\s+(.+)$", line):
                title = m.group(1).strip()
            elif m := re.match(r"^##\s+(.+)$", line):
                current = m.group(1).strip().lower()
                sections.setdefault(current, [])
            else:
                sections.setdefault(current, []).append(line)

        def bullets(*names: str) -> list[str]:
            out: list[str] = []
            for name in names:
                for line in sections.get(name, []):
                    if m := re.match(r"^\s*(?:[-*+]|\d+[.)])\s+(?:\[[ xX]\]\s+)?(.+)$", line):
                        out.append(m.group(1).strip())
            return out

        def prose(*names: str) -> str:
            return "\n".join(line for n in names for line in sections.get(n, [])).strip()

        criteria = bullets("acceptance criteria", "acceptance", "done when")
        goal = prose("goal", "description", "summary")
        return cls(
            title=title,
            goal=goal or title,
            acceptance_criteria=criteria or [f"The goal is achieved: {goal or title}"],
            constraints=bullets("constraints", "rules"),
            notes=prose("notes"),
        )


class DevReport(BaseModel):
    status: Literal["done", "blocked"]
    summary: str
    files_changed: list[str] = Field(default_factory=list)
    how_to_run: str = ""
    assumptions: list[str] = Field(default_factory=list)
    known_gaps: list[str] = Field(default_factory=list)
    blocked_reason: str = ""


class TraceabilityRow(BaseModel):
    criterion: str
    tests: list[str] = Field(default_factory=list)


class TestFailure(BaseModel):
    __test__ = False

    test: str
    reason: str
    suspected_cause: str = ""


class TestReport(BaseModel):
    __test__ = False

    status: Literal["pass", "fail", "blocked"]
    summary: str
    tests_written: list[str] = Field(default_factory=list)
    commands: list[str] = Field(default_factory=list)
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    traceability: list[TraceabilityRow] = Field(default_factory=list)
    uncovered_criteria: list[str] = Field(default_factory=list)
    failures: list[TestFailure] = Field(default_factory=list)
    flaky: list[str] = Field(default_factory=list)
    manual_cases_path: str = ""
    blocked_reason: str = ""


class GateResult(BaseModel):
    name: str
    passed: bool
    reasons: list[str] = Field(default_factory=list)
    metrics: dict[str, object] = Field(default_factory=dict)


class RunStatus(StrEnum):
    RUNNING = "RUNNING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"


class StageRecord(BaseModel):
    stage: str
    iteration: int
    started_at: str
    ended_at: str = ""
    ok: bool = False
    cost_usd: float = 0.0
    turns: int = 0
    artifact: str = ""
    error: str = ""


class Counters(BaseModel):
    build: int = 0
    test_to_dev: int = 0
    security_to_dev: int = 0
    test_gaps: int = 0


class RunState(BaseModel):
    run_id: str
    status: RunStatus = RunStatus.RUNNING
    phase: str = "setup"
    task: TaskSpec
    repo: str
    base_ref: str = "HEAD"
    base_sha: str = ""
    branch: str = ""
    worktree: str = ""
    created_at: str = Field(default_factory=utcnow)
    updated_at: str = Field(default_factory=utcnow)
    counters: Counters = Field(default_factory=Counters)
    feedback: str = ""
    test_files: list[str] = Field(default_factory=list)
    stages: list[StageRecord] = Field(default_factory=list)
    gates: list[GateResult] = Field(default_factory=list)
    total_cost_usd: float = 0.0
    blocked_reason: str = ""
    trace_ids: list[str] = Field(default_factory=list)
    iteration: dict[str, int] = Field(default_factory=dict)
    baseline_ready: bool = False

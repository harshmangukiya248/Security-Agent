"""Durable run state (atomic JSON), run directory layout and the run-level cost budget."""

from __future__ import annotations

import json
import os
import secrets
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from buildcrew.contracts import RunState, utcnow


class BudgetExceeded(RuntimeError):
    pass


class RunBudget:
    def __init__(self, max_usd: float, spent: float = 0.0) -> None:
        self.max_usd = max_usd
        self.spent = spent

    @property
    def remaining(self) -> float:
        return max(0.0, self.max_usd - self.spent)

    def add(self, cost: float) -> None:
        self.spent += cost

    def require(self, minimum: float = 0.05) -> float:
        if self.remaining < minimum:
            raise BudgetExceeded(f"run budget exhausted (${self.spent:.2f} of ${self.max_usd:.2f})")
        return self.remaining


class RunStore:
    """runs/<run_id>/{state.json, spans.jsonl, events.jsonl, *.json artifacts, worktree/}"""

    def __init__(self, runs_dir: Path) -> None:
        self.runs_dir = runs_dir
        runs_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def new_id() -> str:
        return datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)

    def dir(self, run_id: str) -> Path:
        d = self.runs_dir / run_id
        d.mkdir(parents=True, exist_ok=True)
        return d

    def save(self, state: RunState) -> None:
        state.updated_at = utcnow()
        target = self.dir(state.run_id) / "state.json"
        tmp = target.with_suffix(".json.tmp")
        tmp.write_text(state.model_dump_json(indent=2), encoding="utf-8")
        os.replace(tmp, target)

    def load(self, run_id: str) -> RunState:
        path = self.runs_dir / run_id / "state.json"
        if not path.is_file():
            raise FileNotFoundError(f"no such run: {run_id}")
        return RunState.model_validate_json(path.read_text(encoding="utf-8"))

    def list(self) -> list[RunState]:
        out: list[RunState] = []
        for p in sorted(self.runs_dir.glob("*/state.json"), reverse=True):
            try:
                out.append(RunState.model_validate_json(p.read_text(encoding="utf-8")))
            except ValueError:
                continue
        return out

    def write_artifact(self, run_id: str, name: str, data: BaseModel | dict[str, Any]) -> Path:
        path = self.dir(run_id) / name
        payload = data.model_dump_json(indent=2) if isinstance(data, BaseModel) else json.dumps(data, indent=2, default=str)
        path.write_text(payload, encoding="utf-8")
        return path

    def read_artifact(self, run_id: str, name: str) -> dict[str, Any] | None:
        path = self.runs_dir / run_id / name
        if not path.is_file():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def event(self, run_id: str, kind: str, **data: Any) -> None:
        with (self.dir(run_id) / "events.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"at": utcnow(), "kind": kind, **data}, default=str) + "\n")

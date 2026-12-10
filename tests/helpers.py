"""Shared test helpers: git repos, scripted fake agents, fake scan reports, tracing sinks."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from buildcrew.agents.base import AgentRequest, AgentResult, FakeAgentRunner
from buildcrew.config import CrewConfig, load_config
from buildcrew.contracts import DevReport, RunState, TaskSpec, TestReport, TraceabilityRow
from buildcrew.orchestrator.pipeline import Pipeline
from buildcrew.orchestrator.state import RunStore
from buildcrew.tracing.otel import Tracing


def git(path: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=path, check=True, capture_output=True, text=True,
                          encoding="utf-8", errors="replace").stdout


def make_repo(path: Path, files: dict[str, str] | None = None) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "-q", "-b", "main")
    git(path, "config", "user.email", "t@t")
    git(path, "config", "user.name", "t")
    for rel, text in (files or {"README.md": "hello\n"}).items():
        (path / rel).parent.mkdir(parents=True, exist_ok=True)
        (path / rel).write_text(text, encoding="utf-8")
    git(path, "add", "-A")
    git(path, "commit", "-q", "-m", "init")
    return path


def py_script(tmp_path: Path, name: str, body: str) -> str:
    """A shell command running a tiny python script that lives outside the repo."""
    script = tmp_path / "scripts" / name
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text(body, encoding="utf-8")
    assert " " not in f"{sys.executable}{script}", "test needs a path without spaces"
    return f"{sys.executable} {script}"


def make_cfg(tmp_path: Path, **overrides: Any) -> CrewConfig:
    cfg = load_config()
    cfg.runs_dir = str(tmp_path / "runs")
    cfg.gates.test_command = py_script(tmp_path, "ok.py", "import sys\nsys.exit(0)\n")
    cfg.gates.verify_commands = []
    cfg.security.llm = False
    cfg.security.online = False
    for key, value in overrides.items():
        obj = cfg
        *parents, leaf = key.split("__")
        for p in parents:
            obj = getattr(obj, p)
        setattr(obj, leaf, value)
    return cfg


SPEC = TaskSpec(title="Add feature", goal="Add a feature", acceptance_criteria=["first thing", "second thing"])


def dev_result(summary: str = "done", cost: float = 0.5, **kw: Any) -> AgentResult:
    report = DevReport(status="done", summary=summary, files_changed=["feature.py"], **kw)
    return AgentResult(ok=True, output=report.model_dump(), cost_usd=cost, turns=3)


def dev_writes(name: str = "feature.py", text: str = "VALUE = 1\n", cost: float = 0.5, remove: tuple[str, ...] = ()):
    def fn(req: AgentRequest) -> AgentResult:
        (req.cwd / name).write_text(text, encoding="utf-8")
        for r in remove:
            (req.cwd / r).unlink(missing_ok=True)
        return dev_result(cost=cost)
    return fn


def qa_result(status: str = "pass", failed: int = 0, failures: list | None = None, cost: float = 0.3,
                criteria: int = 2, **kw: Any) -> AgentResult:
    report = TestReport(
        status=status, summary="s", passed=3, failed=failed, failures=failures or [],
        traceability=[TraceabilityRow(criterion=f"C{i}", tests=[f"t{i}"]) for i in range(1, criteria + 1)], **kw)
    return AgentResult(ok=True, output=report.model_dump(), cost_usd=cost, turns=2)





def qa_writes(extra: dict[str, str] | None = None, **result_kw: Any):
    def fn(req: AgentRequest) -> AgentResult:
        files = {"tests/test_feature.py": "def test_ok():\n    assert True\n", **(extra or {})}
        for rel, text in files.items():
            p = req.cwd / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        return qa_result(**result_kw)
    return fn


def finding(sev: str = "High", fp: str = "fp1", rule: str = "SEC-X") -> SimpleNamespace:
    return SimpleNamespace(severity=sev, fingerprint=fp, rule_id=rule, id=rule, target="a.py:1",
                           title="bad thing", description="desc", remediation="do better")


def report_of(findings: list[Any], incomplete: bool = False) -> SimpleNamespace:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return SimpleNamespace(findings=findings, counts=counts, incomplete=incomplete, modules=[], suppressed=[])


class FakeScan:
    """scan_fn double: call N returns queue[N] (last entry repeats)."""

    def __init__(self, queue: list[list[Any]] | None = None, incomplete: bool = False) -> None:
        self.queue = queue or [[]]
        self.incomplete = incomplete
        self.calls: list[dict[str, Any]] = []

    def __call__(self, path: Any, **kw: Any) -> SimpleNamespace:
        self.calls.append({"path": path, **kw})
        idx = min(len(self.calls) - 1, len(self.queue) - 1)
        return report_of(self.queue[idx], incomplete=self.incomplete)


class Harness:
    def __init__(self, tmp_path: Path, script: dict[str, Any], *, scan: FakeScan | None = None,
                 repo: Path | None = None, cfg: CrewConfig | None = None, spec: TaskSpec = SPEC) -> None:
        self.cfg = cfg or make_cfg(tmp_path)
        self.repo = repo or make_repo(tmp_path / "repo")
        self.store = RunStore(self.cfg.resolved_runs_dir())
        self.runner = FakeAgentRunner(script)
        self.scan = scan or FakeScan()
        self.spans = InMemorySpanExporter()
        self.state = RunState(run_id=self.store.new_id(), task=spec, repo=str(self.repo))
        self.store.save(self.state)
        self.logs: list[str] = []
        self.tracing = Tracing(self.cfg.tracing, run_dir=self.store.dir(self.state.run_id),
                               exporters=[self.spans], install_global=False)
        self.pipeline = Pipeline(self.cfg, self.store, self.runner, self.tracing,
                                 scan_fn=self.scan, log=self.logs.append)

    def run(self, resumed: bool = False) -> RunState:
        import asyncio

        return asyncio.run(self.pipeline.run(self.state, resumed=resumed))

    def span_names(self) -> list[str]:
        return [s.name for s in self.spans.get_finished_spans()]

    def calls(self, stage: str) -> list[AgentRequest]:
        return [c for c in self.runner.calls if c.stage == stage]

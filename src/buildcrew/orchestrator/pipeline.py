"""The deterministic Dev -> Test -> Security pipeline (a state machine, not an LLM).

Phases: setup -> dev -> build_gate -> test -> test_gate -> security -> done
Loops (all bounded by crew.yaml `retries`, otherwise the run ends BLOCKED):
  build_gate fail      -> dev
  test_gate: failure   -> dev -> build_gate -> test        (regression: tests run again)
  test_gate: coverage  -> test (fix gaps/flakiness)
  security fail (new Critical/High) -> dev -> build_gate -> test -> test_gate -> security
The run never pushes, merges or deploys; it ends AWAITING_APPROVAL for a human.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from buildcrew.agents.base import AgentRequest, AgentResult, AgentRunner
from buildcrew.agents.security import (
    feedback_text,
    fingerprints,
    gate_security,
    run_scan,
)
from buildcrew.agents.stages import build_dev_request, build_test_request
from buildcrew.config import CrewConfig
from buildcrew.contracts import (
    DevReport,
    GateResult,
    RunState,
    RunStatus,
    StageRecord,
    TaskSpec,
    TestReport,
    utcnow,
)
from buildcrew.orchestrator import gates
from buildcrew.orchestrator.state import BudgetExceeded, RunBudget, RunStore
from buildcrew.sandbox import worktree as wt
from buildcrew.sandbox.policy import TEST_WRITABLE_GLOBS, matches_any
from buildcrew.tracing.otel import Tracing, safe_value
from buildcrew.tracing.recorder import StageRecorder

# Files that identify the Test agent's work (protected from Dev in later iterations).
_NON_TEST_FILES = {"package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock"}


class StageFailure(Exception):
    """A stage could not produce a usable result; the run ends BLOCKED."""


class Pipeline:
    def __init__(
        self,
        cfg: CrewConfig,
        store: RunStore,
        runner: AgentRunner,
        tracing: Tracing,
        *,
        scan_fn: Callable[..., Any] | None = None,
        log: Callable[[str], None] = print,
    ) -> None:
        self.cfg, self.store, self.runner, self.t = cfg, store, runner, tracing
        self.scan_fn, self.log = scan_fn, log

    # ------------------------------------------------------------------ public API
    def new_state(self, task: TaskSpec, repo: Path, base_ref: str = "HEAD") -> RunState:
        state = RunState(run_id=self.store.new_id(), task=task, repo=str(repo.resolve()), base_ref=base_ref)
        self.store.save(state)
        return state

    async def run(self, state: RunState, *, resumed: bool = False) -> RunState:
        """Drive `state` to a terminal status. Always saves state and ends the trace cleanly."""
        budget = RunBudget(self.cfg.run_max_usd, spent=state.total_cost_usd)
        state.status = RunStatus.RUNNING
        attrs = {
            "crew.run_id": state.run_id, "crew.task": state.task.title, "crew.repo": Path(state.repo).name,
            "crew.base_ref": state.base_ref, "crew.resumed": resumed,
            "traceloop.workflow.name": "buildcrew", "gen_ai.agent.name": "buildcrew",
        }
        with self.t.span("crew.run", "workflow", attrs) as root:
            state.trace_ids.append(f"{root.get_span_context().trace_id:032x}")
            self.store.save(state)
            try:
                await self._drive(state, budget)
            except BudgetExceeded as exc:
                self._block(state, str(exc))
            except StageFailure as exc:
                self._block(state, str(exc))
            except Exception as exc:  # noqa: BLE001 - record, never lose the run
                state.status = RunStatus.FAILED
                state.blocked_reason = f"{type(exc).__name__}: {exc}"
                self.store.event(state.run_id, "failed", error=state.blocked_reason)
                self.t.set_attrs(root, {"crew.error": state.blocked_reason})
                raise
            finally:
                self.t.set_attrs(root, {
                    "crew.status": state.status.value, "crew.phase": state.phase,
                    "crew.branch": state.branch, "crew.base_sha": state.base_sha,
                    "crew.total_cost_usd": state.total_cost_usd, "crew.blocked_reason": state.blocked_reason,
                    "crew.test_gaps_used": state.counters.test_gaps,
                })
                self._write_summary(state)
                self.store.save(state)
        return state

    # ------------------------------------------------------------------ state machine
    async def _drive(self, state: RunState, budget: RunBudget) -> None:
        handlers = {
            "setup": self._setup, "dev": self._dev, "build_gate": self._build_gate, "test": self._test,
            "test_gate": self._test_gate, "security": self._security,
        }
        while state.status == RunStatus.RUNNING:
            if state.phase == "done":
                state.status = RunStatus.AWAITING_APPROVAL
                self.log("run complete: awaiting your approval")
                break
            handler = handlers.get(state.phase)
            if handler is None:
                raise RuntimeError(f"unknown phase {state.phase!r}")
            self.log(f"[{state.run_id}] phase: {state.phase}")
            self.store.event(state.run_id, "phase", phase=state.phase)
            await handler(state, budget)
            self.store.save(state)

    def _block(self, state: RunState, reason: str) -> None:
        state.status = RunStatus.BLOCKED
        state.blocked_reason = reason
        self.store.event(state.run_id, "blocked", reason=reason, phase=state.phase)
        self.log(f"BLOCKED at {state.phase}: {reason}")

    # ------------------------------------------------------------------ helpers
    def _record_gate(self, state: RunState, gate: GateResult) -> None:
        state.gates.append(gate)
        with self.t.span(f"gate.{gate.name}", "task", {
            "crew.gate": gate.name, "crew.gate_passed": gate.passed, "crew.gate_reasons": "\n".join(gate.reasons),
            "crew.gate_metrics": gate.metrics,
        }) as span:
            if not gate.passed:
                span.add_event("gate.failed", self.t.attrs({"reasons": "\n".join(gate.reasons)[:1500]}))
        self.store.event(state.run_id, "gate", name=gate.name, passed=gate.passed, reasons=gate.reasons[:5])

    def _worktree(self, state: RunState) -> Path:
        return Path(state.worktree)

    def _last_report(self, state: RunState, stage: str, model: type) -> Any | None:
        it = state.iteration.get(stage, 0)
        for n in range(it, 0, -1):
            data = self.store.read_artifact(state.run_id, f"{stage}-report.iter{n}.json")
            if data is not None:
                return model.model_validate(data)
        return None

    async def _agent_stage(
        self, state: RunState, budget: RunBudget, stage: str, build: Callable[[StageRecorder | None], AgentRequest]
    ) -> tuple[AgentResult, int]:
        remaining = budget.require()
        iteration = state.iteration.get(stage, 0) + 1
        state.iteration[stage] = iteration
        record = StageRecord(stage=stage, iteration=iteration, started_at=utcnow())
        state.stages.append(record)
        attrs = {"crew.stage": stage, "crew.iteration": iteration, "gen_ai.agent.name": f"{stage}-agent"}
        with self.t.span(f"stage.{stage}", "agent", {**attrs, "crew.iteration_label": f"{stage}#{iteration}"}) as span:
            recorder = StageRecorder(self.t, span)
            req = build(recorder)
            req.max_usd = min(req.max_usd, remaining)
            recorder.system_prompt, recorder.prompt = req.system_prompt, req.prompt
            self.t.set_attrs(span, {"crew.model": req.model, "crew.skills": ", ".join(req.skills)})
            result = await self.runner.run(req)
            self.t.set_attrs(span, {
                "crew.ok": result.ok, "crew.error": result.error or None,
                "crew.cost_usd": result.cost_usd or None, "crew.turns": result.turns or None,
            })
            if not result.ok:
                from opentelemetry.trace import StatusCode
                span.set_status(StatusCode.ERROR, safe_value(result.error, 300))
        budget.add(result.cost_usd)
        state.total_cost_usd = budget.spent
        record.cost_usd, record.turns = result.cost_usd, result.turns
        record.ended_at, record.ok, record.error = utcnow(), result.ok, result.error
        return result, iteration

    def _save_report(self, state: RunState, stage: str, iteration: int, report: Any) -> None:
        name = f"{stage}-report.iter{iteration}.json"
        self.store.write_artifact(state.run_id, name, report)
        state.stages[-1].artifact = name

    # ------------------------------------------------------------------ phases
    async def _setup(self, state: RunState, budget: RunBudget) -> None:
        with self.t.span("setup", "task", {"crew.stage": "setup"}):
            if not state.worktree:
                created = wt.create_worktree(
                    Path(state.repo), self.cfg.resolved_runs_dir(), state.run_id, state.base_ref
                )
                state.worktree, state.branch, state.base_sha = str(created.path), created.branch, created.base_sha
                self.store.save(state)
            root = self._worktree(state)
            timeout = self.cfg.gates.command_timeout_s
            for cmd in self.cfg.gates.setup_commands or gates.detect_setup_commands(root):
                with self.t.span("setup.command", "task", {"crew.command": cmd}) as span:
                    res = await asyncio.to_thread(gates.run_command, cmd, root, timeout)
                    self.t.set_attrs(span, {"crew.exit_code": res.code, "traceloop.entity.output": res.tail})
                if res.code != 0:
                    raise StageFailure(f"setup command failed: `{cmd}` (exit {res.code})")
            verify = self.cfg.gates.verify_commands or gates.detect_verify_commands(root)
            with self.t.span("baseline.verify", "task", {"crew.commands": ", ".join(verify)}):
                baseline = await asyncio.to_thread(gates.run_verify, root, verify, timeout)
            self.store.write_artifact(state.run_id, "baseline-verify.json", baseline)
            with self.t.span("baseline.security", "task", {"secscout.llm": False}) as span:
                try:
                    report = await asyncio.to_thread(
                        run_scan, self.cfg.security, root, self.store.dir(state.run_id) / "security-baseline",
                        llm=False, scan_fn=self.scan_fn,
                    )
                    fps = sorted(fingerprints(report))
                    self.t.set_attrs(span, {"secscout.findings": len(report.findings)})
                except Exception as exc:  # noqa: BLE001 - baseline is best effort; gate falls back to "all"
                    fps = None
                    self.t.set_attrs(span, {"crew.error": f"{type(exc).__name__}: {exc}"})
                    self.log(f"warning: baseline security scan failed ({exc}); gating on all findings")
            self.store.write_artifact(state.run_id, "baseline-security.json", {"fingerprints": fps})
            state.baseline_ready = True
            state.phase = "dev"

    async def _dev(self, state: RunState, budget: RunBudget) -> None:
        previous: DevReport | None = self._last_report(state, "dev", DevReport)
        result, it = await self._agent_stage(
            state, budget, "dev", lambda rec: build_dev_request(self.cfg, state, previous, rec)
        )
        if not result.ok or result.output is None:
            raise StageFailure(f"Dev stage failed: {result.error}")
        try:
            report = DevReport.model_validate(result.output)
        except ValidationError as exc:
            raise StageFailure(f"Dev report did not match the contract: {exc.errors()[:3]}") from exc
        self._save_report(state, "dev", it, report)
        if report.status == "blocked":
            raise StageFailure(f"Dev agent blocked: {report.blocked_reason or report.summary}")
        root = self._worktree(state)
        with self.t.span("git.commit", "task", {"crew.stage": "dev", "crew.iteration": it}) as span:
            sha = wt.commit_all(root, f"feat(crew): {state.task.title} [dev #{it}]\n\nBuildCrew run {state.run_id}")
            self.t.set_attrs(span, {"crew.commit": sha or "no changes"})
        if not wt.files_changed_since(root, state.base_sha):
            raise StageFailure("Dev stage finished but produced no changes")
        state.feedback = ""
        state.phase = "build_gate"

    async def _build_gate(self, state: RunState, budget: RunBudget) -> None:
        root = self._worktree(state)
        verify = self.cfg.gates.verify_commands or gates.detect_verify_commands(root)
        current = await asyncio.to_thread(gates.run_verify, root, verify, self.cfg.gates.command_timeout_s)
        baseline = self.store.read_artifact(state.run_id, "baseline-verify.json") or {}
        gate = gates.gate_build(current, baseline)
        self._record_gate(state, gate)
        if gate.passed:
            state.phase = "test"
        elif state.counters.build < self.cfg.retries.build:
            state.counters.build += 1
            state.feedback = "BUILD GATE FAILED (new errors vs the baseline):\n" + "\n".join(gate.reasons)
            state.phase = "dev"
        else:
            raise StageFailure(f"build gate still failing after {self.cfg.retries.build} retries")

    async def _test(self, state: RunState, budget: RunBudget) -> None:
        dev = self._last_report(state, "dev", DevReport)
        if dev is None:
            raise StageFailure("no Dev report available for the Test stage")
        root = self._worktree(state)
        stat, diff = wt.diff_since(root, state.base_sha)
        it_next = state.iteration.get("test", 0) + 1
        result, it = await self._agent_stage(
            state, budget, "test", lambda rec: build_test_request(self.cfg, state, dev, stat, diff, it_next, rec)
        )
        if not result.ok or result.output is None:
            raise StageFailure(f"Test stage failed: {result.error}")
        try:
            report = TestReport.model_validate(result.output)
        except ValidationError as exc:
            raise StageFailure(f"Test report did not match the contract: {exc.errors()[:3]}") from exc
        self._save_report(state, "test", it, report)

        # Enforce the write boundary after the fact too (defence in depth beyond the hook).
        changed = wt.changed_paths(root)
        violations = [p for p in changed if not matches_any(p, TEST_WRITABLE_GLOBS)]
        if violations:
            wt.revert_paths(root, violations)
            state.stages[-1].error = "reverted non-test writes: " + ", ".join(violations[:10])
            self.store.event(state.run_id, "test_write_violation", paths=violations)
        kept = [p for p in changed if p not in violations]
        with self.t.span("git.commit", "task", {"crew.stage": "test", "crew.iteration": it}) as span:
            sha = wt.commit_all(root, f"test(crew): {state.task.title} [test #{it}]\n\nBuildCrew run {state.run_id}")
            self.t.set_attrs(span, {"crew.commit": sha or "no changes", "crew.reverted": violations})
        for p in kept:
            if p not in state.test_files and p not in _NON_TEST_FILES:
                state.test_files.append(p)
        state.phase = "test_gate"

    async def _test_gate(self, state: RunState, budget: RunBudget) -> None:
        report = self._last_report(state, "test", TestReport)
        if report is None:
            raise StageFailure("no Test report available for the test gate")
        root = self._worktree(state)
        cmd = self.cfg.gates.test_command or gates.detect_test_command(root)
        independent = None
        if cmd:
            with self.t.span("gate.test.rerun", "task", {"crew.command": cmd}) as span:
                independent = await asyncio.to_thread(gates.run_command, cmd, root, self.cfg.gates.command_timeout_s)
                self.t.set_attrs(span, {"crew.exit_code": independent.code,
                                        "traceloop.entity.output": independent.tail})
        gate = gates.gate_test(report, state.task, independent)
        self._record_gate(state, gate)
        kind = str(gate.metrics.get("kind"))
        if gate.passed:
            state.feedback = ""
            state.phase = "security"
        elif kind == "blocked":
            raise StageFailure("; ".join(gate.reasons))
        elif kind == "coverage":
            if state.counters.test_gaps >= self.cfg.retries.test_gaps:
                raise StageFailure("test coverage gaps remain after retry: " + "; ".join(gate.reasons))
            state.counters.test_gaps += 1
            state.feedback = "TEST GATE: fix these gaps in your tests (do not touch production code):\n" + "\n".join(gate.reasons)
            state.phase = "test"
        else:
            if state.counters.test_to_dev >= self.cfg.retries.test_to_dev:
                raise StageFailure(f"tests still failing after {self.cfg.retries.test_to_dev} fix attempts")
            state.counters.test_to_dev += 1
            lines = [f"- {f.test}: {f.reason} (suspected: {f.suspected_cause or 'unknown'})" for f in report.failures]
            state.feedback = (
                "TEST GATE FAILED. Fix the production code (tests are protected and correct unless proven otherwise):\n"
                + "\n".join(lines + gate.reasons)
            )
            state.phase = "dev"

    async def _security(self, state: RunState, budget: RunBudget) -> None:
        root = self._worktree(state)
        it = state.iteration.get("security", 0) + 1
        state.iteration["security"] = it
        record = StageRecord(stage="security", iteration=it, started_at=utcnow())
        state.stages.append(record)
        with self.t.span("git.squash", "task", {"crew.stage": "security"}) as sq:
            sha = wt.squash_to_base(
                root, state.base_sha,
                f"feat(crew): {state.task.title}\n\nBuildCrew run {state.run_id} (stage commits squashed)",
            )
            self.t.set_attrs(sq, {"crew.commit": sha or "no changes"})
        out_dir = self.store.dir(state.run_id) / f"security-iter{it}"
        baseline_data = self.store.read_artifact(state.run_id, "baseline-security.json") or {}
        raw = baseline_data.get("fingerprints")
        baseline = set(raw) if raw is not None else None
        with self.t.span("stage.security", "agent", {
            "crew.stage": "security", "crew.iteration": it, "gen_ai.agent.name": "security-agent",
            "crew.skills": "bc-security:*",
        }) as span:
            try:
                report = await asyncio.to_thread(
                    run_scan, self.cfg.security, root, out_dir, scan_fn=self.scan_fn
                )
            except Exception as exc:  # noqa: BLE001
                record.ended_at, record.error = utcnow(), f"{type(exc).__name__}: {exc}"
                raise StageFailure(f"security scan crashed: {exc}") from exc
            gate = gate_security(report, self.cfg.security, baseline)
            self.t.set_attrs(span, {
                "secscout.findings": len(report.findings), "secscout.counts": dict(report.counts),
                "secscout.incomplete": bool(report.incomplete), "crew.ok": gate.passed,
            })
        record.ended_at, record.ok, record.artifact = utcnow(), gate.passed, f"security-iter{it}/security-report.json"
        self._record_gate(state, gate)
        if gate.passed:
            state.feedback = ""
            state.phase = "done"
        elif report.incomplete:
            raise StageFailure("security scan incomplete: " + "; ".join(gate.reasons[:3]))
        elif state.counters.security_to_dev >= self.cfg.retries.security_to_dev:
            raise StageFailure(f"new Critical/High findings remain after {self.cfg.retries.security_to_dev} fix attempts")
        else:
            state.counters.security_to_dev += 1
            state.feedback = feedback_text(report, self.cfg.security, baseline)
            state.phase = "dev"

    # ------------------------------------------------------------------ summary
    def _write_summary(self, state: RunState) -> None:
        lines = [
            f"# BuildCrew run {state.run_id}", "",
            f"- Task: **{state.task.title}**", f"- Status: **{state.status.value}** (phase `{state.phase}`)",
            f"- Branch: `{state.branch}`  base: `{state.base_sha[:10]}`",
            f"- Worktree: `{state.worktree}`", f"- Cost: ${state.total_cost_usd:.2f}",
            f"- Trace id(s): {', '.join(state.trace_ids) or 'n/a'}",
        ]
        if state.blocked_reason:
            lines += ["", f"**Blocked:** {state.blocked_reason}"]
        lines += ["", "## Stages", "", "| stage | # | ok | turns | cost | error |", "|---|---|---|---|---|---|"]
        for s in state.stages:
            ok = "yes" if s.ok else "no"
            lines.append(f"| {s.stage} | {s.iteration} | {ok} | {s.turns} | ${s.cost_usd:.2f} | {s.error[:80]} |")
        lines += ["", "## Gates", ""]
        for g in state.gates:
            lines.append(f"- **{g.name}**: {'PASS' if g.passed else 'FAIL'} {json.dumps(g.metrics, default=str)[:200]}")
            lines += [f"  - {r.splitlines()[0][:160]}" for r in g.reasons[:5] if r]
        if state.status == RunStatus.AWAITING_APPROVAL:
            lines += [
                "", "## Review and approve", "",
                f"    git -C \"{state.repo}\" diff {state.base_sha[:10]}..{state.branch}",
                f"    buildcrew approve {state.run_id}      # records approval; BuildCrew never merges or pushes",
            ]
        (self.store.dir(state.run_id) / "RUN-SUMMARY.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

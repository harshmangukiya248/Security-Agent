from pathlib import Path

import pytest

from buildcrew.agents.base import AgentResult
from buildcrew.contracts import RunStatus, TestFailure
from buildcrew.sandbox import worktree as wt

from .helpers import (
    SPEC,
    FakeScan,
    Harness,
    dev_writes,
    finding,
    git,
    make_cfg,
    py_script,
    qa_writes,
)


def happy(tmp_path: Path, **kw) -> Harness:  # type: ignore[no-untyped-def]
    return Harness(tmp_path, {"dev": dev_writes(), "test": qa_writes()}, **kw)


def test_happy_path(tmp_path: Path) -> None:
    h = happy(tmp_path)
    state = h.run()
    assert state.status == RunStatus.AWAITING_APPROVAL, state.blocked_reason
    assert state.phase == "done"
    assert [s.stage for s in state.stages] == ["dev", "test", "security"]
    assert state.total_cost_usd == pytest.approx(0.8)
    # stage commits are squashed into one clean commit on top of the base before the security scan
    log = git(Path(state.worktree), "log", f"{state.base_sha}..HEAD", "--format=%s").splitlines()
    assert len(log) == 1 and log[0].startswith("feat(crew)")
    files = git(Path(state.worktree), "diff", "--name-only", state.base_sha).split()
    assert "feature.py" in files and "tests/test_feature.py" in files
    # the user's repo is untouched except for the new branch
    assert not (h.repo / "feature.py").exists()
    assert f"crew/{state.run_id}" in git(h.repo, "branch")
    summary = (h.store.dir(state.run_id) / "RUN-SUMMARY.md").read_text(encoding="utf-8")
    assert "AWAITING_APPROVAL" in summary and "buildcrew approve" in summary
    # state persisted
    assert h.store.load(state.run_id).status == RunStatus.AWAITING_APPROVAL


def test_trace_is_one_tree(tmp_path: Path) -> None:
    h = happy(tmp_path)
    h.run()
    spans = h.spans.get_finished_spans()
    assert len({s.context.trace_id for s in spans}) == 1
    names = h.span_names()
    for expected in ("crew.run", "setup", "stage.dev", "stage.test", "stage.security",
                     "gate.build", "gate.test", "gate.security", "git.commit"):
        assert expected in names, expected
    root = next(s for s in spans if s.name == "crew.run")
    assert root.parent is None
    assert root.attributes["crew.status"] == "AWAITING_APPROVAL"
    stage_dev = next(s for s in spans if s.name == "stage.dev")
    assert stage_dev.parent.span_id == root.context.span_id
    assert stage_dev.attributes["gen_ai.agent.name"] == "dev-agent"
    # local audit trail is written next to the state
    assert (h.store.dir(h.state.run_id) / "spans.jsonl").stat().st_size > 0


def test_dev_prompt_has_criteria_ids_and_test_gets_diff(tmp_path: Path) -> None:
    h = happy(tmp_path)
    h.run()
    assert "C1: first thing" in h.calls("dev")[0].prompt and "C2: second thing" in h.calls("dev")[0].prompt
    qa = h.calls("test")[0]
    assert "feature.py" in qa.prompt and "VALUE = 1" in qa.prompt
    assert "Dev handoff" in qa.prompt
    assert qa.policy.writable_globs  # test agent is write-restricted
    assert h.calls("dev")[0].plugin_dir.name == "dev" and "bc-dev:spec-to-plan" in h.calls("dev")[0].skills
    assert "bc-test:risk-based-test-planning" in qa.skills


def test_failing_tests_loop_back_to_dev_then_pass(tmp_path: Path) -> None:
    fail = qa_writes(status="fail", failed=1, failures=[
        TestFailure(test="t1", reason="expected 2 got 1", suspected_cause="feature.py")])
    h = Harness(tmp_path, {
        "dev": [dev_writes(), dev_writes(text="VALUE = 2\n")],
        "test": [fail, qa_writes()],
    })
    state = h.run()
    assert state.status == RunStatus.AWAITING_APPROVAL, state.blocked_reason
    assert state.counters.test_to_dev == 1
    dev2 = h.calls("dev")[1]
    assert "expected 2 got 1" in dev2.prompt and "FEEDBACK" in dev2.prompt
    # tests from iteration 1 are protected from the Dev agent in iteration 2
    assert "tests/test_feature.py" in dev2.policy.protected_paths
    assert [s.stage for s in state.stages] == ["dev", "test", "dev", "test", "security"]


def test_test_retries_exhausted_blocks(tmp_path: Path) -> None:
    always_fail = qa_writes(status="fail", failed=1,
                              failures=[TestFailure(test="t1", reason="nope")])
    h = Harness(tmp_path, {"dev": dev_writes(), "test": always_fail})
    state = h.run()
    assert state.status == RunStatus.BLOCKED
    assert state.counters.test_to_dev == 3 and "still failing" in state.blocked_reason
    assert len(h.calls("dev")) == 4  # first attempt + 3 fixes
    assert "security" not in [s.stage for s in state.stages]  # never reaches security with failing tests


def test_independent_rerun_catches_lying_test_agent(tmp_path: Path) -> None:
    cfg = make_cfg(tmp_path)
    cfg.gates.test_command = py_script(tmp_path, "bad.py", "import sys\nprint('1 failed')\nsys.exit(1)\n")
    cfg.retries.test_to_dev = 0
    h = Harness(tmp_path, {"dev": dev_writes(), "test": qa_writes()}, cfg=cfg)  # agent claims pass
    state = h.run()
    assert state.status == RunStatus.BLOCKED
    assert "independent re-run" in " ".join(state.gates[-1].reasons)


def test_coverage_gap_reruns_test_agent_not_dev(tmp_path: Path) -> None:
    h = Harness(tmp_path, {
        "dev": dev_writes(),
        "test": [qa_writes(criteria=1), qa_writes(criteria=2)],
    })
    state = h.run()
    assert state.status == RunStatus.AWAITING_APPROVAL
    assert state.counters.test_gaps == 1 and state.counters.test_to_dev == 0
    assert len(h.calls("dev")) == 1 and len(h.calls("test")) == 2
    assert "C2" in h.calls("test")[1].prompt and "fix these gaps" in h.calls("test")[1].prompt


def test_test_agent_production_writes_are_reverted(tmp_path: Path) -> None:
    h = Harness(tmp_path, {"dev": dev_writes(), "test": qa_writes(extra={"src/prod.py": "HACK = 1\n"})})
    state = h.run()
    assert state.status == RunStatus.AWAITING_APPROVAL
    assert not (Path(state.worktree) / "src" / "prod.py").exists()
    assert "src/prod.py" not in git(Path(state.worktree), "ls-files")
    assert "reverted" in next(s for s in state.stages if s.stage == "test").error


def test_build_gate_failure_sends_feedback_to_dev(tmp_path: Path) -> None:
    cfg = make_cfg(tmp_path)
    cfg.gates.verify_commands = [py_script(tmp_path, "chk.py",
        "import os, sys\nif os.path.exists('BAD'):\n    print('error: BAD file present')\n    sys.exit(1)\n")]
    h = Harness(tmp_path, {
        "dev": [dev_writes("BAD", "x"), dev_writes(remove=("BAD",))], "test": qa_writes()}, cfg=cfg)
    state = h.run()
    assert state.status == RunStatus.AWAITING_APPROVAL, state.blocked_reason
    assert state.counters.build == 1
    assert "BUILD GATE FAILED" in h.calls("dev")[1].prompt and "BAD file present" in h.calls("dev")[1].prompt
    assert not (Path(state.worktree) / "BAD").exists()


def test_preexisting_build_errors_do_not_block(tmp_path: Path) -> None:
    cfg = make_cfg(tmp_path)
    cfg.gates.verify_commands = [py_script(tmp_path, "old.py", "import sys\nprint('error: legacy problem')\nsys.exit(1)\n")]
    state = Harness(tmp_path, {"dev": dev_writes(), "test": qa_writes()}, cfg=cfg).run()
    assert state.status == RunStatus.AWAITING_APPROVAL
    assert state.counters.build == 0


def test_security_findings_loop_through_dev_test_and_security(tmp_path: Path) -> None:
    scan = FakeScan([[], [finding("High", "new1")], []])  # baseline clean, run 1 new High, run 2 clean
    h = Harness(tmp_path, {"dev": [dev_writes(), dev_writes(text="VALUE = 3\n")],
                           "test": [qa_writes(), qa_writes()]}, scan=scan)
    state = h.run()
    assert state.status == RunStatus.AWAITING_APPROVAL, state.blocked_reason
    assert state.counters.security_to_dev == 1
    assert "[High] SEC-X" in h.calls("dev")[1].prompt and "do better" in h.calls("dev")[1].prompt
    assert len(h.calls("test")) == 2  # regression: tests re-run after the security fix
    assert len(scan.calls) == 3
    assert scan.calls[0]["llm"] is False  # cheap baseline scan


def test_preexisting_findings_do_not_block_in_new_only_mode(tmp_path: Path) -> None:
    old = finding("Critical", "old1")
    h = happy(tmp_path, scan=FakeScan([[old], [old]]))
    state = h.run()
    assert state.status == RunStatus.AWAITING_APPROVAL
    assert state.gates[-1].metrics["pre_existing_blocking"] == 1


def test_all_mode_blocks_on_preexisting(tmp_path: Path) -> None:
    cfg = make_cfg(tmp_path)
    cfg.security.gate_mode = "all"
    cfg.retries.security_to_dev = 0
    old = finding("Critical", "old1")
    h = Harness(tmp_path, {"dev": dev_writes(), "test": qa_writes()}, scan=FakeScan([[old], [old]]), cfg=cfg)
    assert h.run().status == RunStatus.BLOCKED


def test_security_retries_exhausted_blocks(tmp_path: Path) -> None:
    scan = FakeScan([[], [finding("Critical", "n1")]])
    h = Harness(tmp_path, {"dev": dev_writes(), "test": qa_writes()}, scan=scan)
    state = h.run()
    assert state.status == RunStatus.BLOCKED and "Critical/High" in state.blocked_reason
    assert state.counters.security_to_dev == 2


def test_incomplete_scan_blocks_not_loops(tmp_path: Path) -> None:
    h = happy(tmp_path, scan=FakeScan([[]], incomplete=True))
    state = h.run()
    assert state.status == RunStatus.BLOCKED and "incomplete" in state.blocked_reason
    assert len(h.calls("dev")) == 1


def test_run_budget_cap(tmp_path: Path) -> None:
    cfg = make_cfg(tmp_path)
    cfg.run_max_usd = 1.0
    h = Harness(tmp_path, {"dev": dev_writes(cost=0.99), "test": qa_writes()}, cfg=cfg)
    state = h.run()
    assert state.status == RunStatus.BLOCKED and "budget" in state.blocked_reason
    assert h.calls("test") == []


def test_stage_budget_is_capped_by_remaining(tmp_path: Path) -> None:
    cfg = make_cfg(tmp_path)
    cfg.run_max_usd = 3.0
    h = Harness(tmp_path, {"dev": dev_writes(cost=2.5), "test": qa_writes()}, cfg=cfg)
    h.run()
    assert h.calls("dev")[0].max_usd == 3.0 and h.calls("test")[0].max_usd == pytest.approx(0.5)


def test_dev_blocked_and_failed_stage(tmp_path: Path) -> None:
    from buildcrew.contracts import DevReport

    blocked = lambda req: AgentResult(ok=True, output=DevReport(  # noqa: E731
        status="blocked", summary="s", blocked_reason="spec is ambiguous").model_dump())
    state = Harness(tmp_path, {"dev": blocked, "test": qa_writes()}).run()
    assert state.status == RunStatus.BLOCKED and "ambiguous" in state.blocked_reason

    failed = lambda req: AgentResult(ok=False, error="stage timed out")  # noqa: E731
    state2 = Harness(tmp_path / "b", {"dev": failed, "test": qa_writes()}).run()
    assert state2.status == RunStatus.BLOCKED and "timed out" in state2.blocked_reason


def test_dev_without_changes_blocks(tmp_path: Path) -> None:
    nothing = lambda req: AgentResult(ok=True, output={"status": "done", "summary": "did nothing"})  # noqa: E731
    state = Harness(tmp_path, {"dev": nothing, "test": qa_writes()}).run()
    assert state.status == RunStatus.BLOCKED and "no changes" in state.blocked_reason


def test_invalid_report_blocks(tmp_path: Path) -> None:
    junk = lambda req: AgentResult(ok=True, output={"nonsense": 1})  # noqa: E731
    state = Harness(tmp_path, {"dev": junk, "test": qa_writes()}).run()
    assert state.status == RunStatus.BLOCKED and "contract" in state.blocked_reason


def test_resume_after_block_continues_from_saved_phase(tmp_path: Path) -> None:
    failed = lambda req: AgentResult(ok=False, error="boom")  # noqa: E731
    h = Harness(tmp_path, {"dev": failed, "test": qa_writes()})
    state = h.run()
    assert state.status == RunStatus.BLOCKED and state.phase == "dev"
    worktree = state.worktree

    from buildcrew.agents.base import FakeAgentRunner

    h.pipeline.runner = FakeAgentRunner({"dev": dev_writes(), "test": qa_writes()})
    reloaded = h.store.load(state.run_id)
    resumed = h.pipeline and __import__("asyncio").run(h.pipeline.run(reloaded, resumed=True))
    assert resumed.status == RunStatus.AWAITING_APPROVAL, resumed.blocked_reason
    assert resumed.worktree == worktree  # same worktree reused
    assert len(resumed.trace_ids) == 2  # each (re)start is its own trace


def test_unhandled_exception_marks_failed_and_still_saves(tmp_path: Path) -> None:
    def explode(req):  # type: ignore[no-untyped-def]
        raise RuntimeError("kaboom")

    h = Harness(tmp_path, {"dev": explode, "test": qa_writes()})
    with pytest.raises(RuntimeError):
        h.run()
    assert h.store.load(h.state.run_id).status == RunStatus.FAILED
    root = next(s for s in h.spans.get_finished_spans() if s.name == "crew.run")
    assert root.attributes["crew.status"] == "FAILED"


def test_secret_never_reaches_spans(tmp_path: Path) -> None:
    secret = "sk-ant-" + "Z" * 40
    h = Harness(tmp_path, {"dev": dev_writes(), "test": qa_writes()},
                spec=SPEC.model_copy(update={"goal": f"use key {secret} to call the api"}))
    h.run()
    blob = " ".join(str(dict(s.attributes)) for s in h.spans.get_finished_spans())
    assert secret not in blob and "Z" * 40 not in blob


def test_setup_command_failure_blocks(tmp_path: Path) -> None:
    cfg = make_cfg(tmp_path)
    cfg.gates.setup_commands = [py_script(tmp_path, "s.py", "import sys\nsys.exit(3)\n")]
    state = Harness(tmp_path, {"dev": dev_writes(), "test": qa_writes()}, cfg=cfg).run()
    assert state.status == RunStatus.BLOCKED and "setup command failed" in state.blocked_reason


def test_new_branch_not_checked_out_in_user_repo(tmp_path: Path) -> None:
    h = happy(tmp_path)
    h.run()
    assert git(h.repo, "rev-parse", "--abbrev-ref", "HEAD").strip() == "main"
    assert wt.is_git_repo(Path(h.state.worktree))

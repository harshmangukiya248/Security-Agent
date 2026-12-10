import json
from pathlib import Path

from buildcrew.contracts import TaskSpec, TestReport, TraceabilityRow
from buildcrew.orchestrator import gates
from buildcrew.orchestrator.gates import CommandResult

MD = """# Add invite expiry

## Goal
Invites must expire after 7 days.

## Acceptance criteria
- Expired invites are rejected with 410
- Valid invites still work
1. Expiry is configurable

## Constraints
- Do not change the DB schema

## Notes
See lib/invites.ts
"""


def test_task_markdown_parsing() -> None:
    t = TaskSpec.from_markdown(MD)
    assert t.title == "Add invite expiry"
    assert t.goal == "Invites must expire after 7 days."
    assert t.acceptance_criteria == [
        "Expired invites are rejected with 410", "Valid invites still work", "Expiry is configurable"]
    assert t.constraints == ["Do not change the DB schema"]
    assert "invites.ts" in t.notes


def test_task_without_criteria_gets_default() -> None:
    t = TaskSpec.from_markdown("# T\n\nDo the thing.\n")
    assert len(t.acceptance_criteria) == 1


def test_task_yaml(tmp_path: Path) -> None:
    f = tmp_path / "t.yaml"
    f.write_text("title: A\ngoal: B\nacceptance_criteria: [x, y]\n", encoding="utf-8")
    assert TaskSpec.from_file(f).acceptance_criteria == ["x", "y"]


def test_error_fingerprints_ignore_positions() -> None:
    a = gates.error_fingerprints("src/a.ts(12,5): error TS2322: Type 'x' is not assignable")
    b = gates.error_fingerprints("src/a.ts(40,9): error TS2322: Type 'x' is not assignable")
    assert a == b and a
    assert gates.error_fingerprints("src/a.ts:12:5 - error TS1: boom") == gates.error_fingerprints(
        "src/a.ts:99:1 - error TS1: boom")


def verify(code: int, errors: list[str]) -> dict[str, object]:
    return {"code": code, "errors": errors, "timed_out": False, "tail": "\n".join(errors)}


def test_build_gate_tolerates_baseline_errors() -> None:
    base = {"tsc": verify(2, ["e1", "e2"])}
    assert gates.gate_build({"tsc": verify(2, ["e1", "e2"])}, base).passed
    g = gates.gate_build({"tsc": verify(2, ["e1", "e2", "e3"])}, base)
    assert not g.passed and g.metrics["new_errors"] == 1
    assert gates.gate_build({"tsc": verify(2, ["e1"])}, base).passed  # fewer errors is fine


def test_build_gate_detects_new_breakage_without_error_lines() -> None:
    g = gates.gate_build({"x": verify(1, [])}, {"x": verify(0, [])})
    assert not g.passed


def test_build_gate_timeout_fails() -> None:
    cur = verify(124, [])
    cur["timed_out"] = True
    assert not gates.gate_build({"x": cur}, {"x": verify(0, [])}).passed


def test_detect_commands(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(json.dumps(
        {"scripts": {"typecheck": "tsc", "lint": "eslint .", "test": "vitest run"}}), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    assert gates.detect_setup_commands(tmp_path) == ["npm ci"]
    assert gates.detect_verify_commands(tmp_path) == ["npm run typecheck", "npm run lint"]
    assert gates.detect_test_command(tmp_path) == "npm test"
    (tmp_path / "pnpm-lock.yaml").write_text("", encoding="utf-8")
    assert gates.detect_setup_commands(tmp_path) == ["pnpm install --frozen-lockfile"]


def test_placeholder_npm_test_is_ignored(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(json.dumps(
        {"scripts": {"test": "echo \"Error: no test specified\" && exit 1"}}), encoding="utf-8")
    assert gates.detect_test_command(tmp_path) is None


SPEC = TaskSpec(title="t", goal="g", acceptance_criteria=["a", "b"])


def report(**kw: object) -> TestReport:
    base: dict[str, object] = dict(
        status="pass", summary="s", passed=4, traceability=[
            TraceabilityRow(criterion="C1", tests=["t1"]), TraceabilityRow(criterion="c2", tests=["t2"])])
    base.update(kw)
    return TestReport(**base)  # type: ignore[arg-type]


def test_test_gate_pass_and_kinds() -> None:
    ok = CommandResult("npm test", 0, "")
    g = gates.gate_test(report(), SPEC, ok)
    assert g.passed and g.metrics["kind"] == "ok"
    assert gates.gate_test(report(), SPEC, None).passed

    fail = gates.gate_test(report(status="fail", failed=1), SPEC, ok)
    assert not fail.passed and fail.metrics["kind"] == "failure"

    rerun = gates.gate_test(report(), SPEC, CommandResult("npm test", 1, "boom"))
    assert not rerun.passed and rerun.metrics["kind"] == "failure"

    gap = gates.gate_test(report(traceability=[TraceabilityRow(criterion="C1", tests=["t"])]), SPEC, ok)
    assert not gap.passed and gap.metrics["kind"] == "coverage" and "C2" in gap.reasons[0]

    flaky = gates.gate_test(report(flaky=["t1"]), SPEC, ok)
    assert flaky.metrics["kind"] == "coverage"

    blocked = gates.gate_test(report(status="blocked", blocked_reason="no db"), SPEC, ok)
    assert blocked.metrics["kind"] == "blocked"


def test_failure_outranks_coverage() -> None:
    g = gates.gate_test(report(status="fail", failed=2, traceability=[]), SPEC, None)
    assert g.metrics["kind"] == "failure"

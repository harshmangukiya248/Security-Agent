"""Deterministic gates. The orchestrator verifies; it never just trusts an agent's report."""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from buildcrew.contracts import GateResult, TaskSpec, TestReport

OUTPUT_TAIL = 6000


@dataclass
class CommandResult:
    command: str
    code: int
    output: str
    timed_out: bool = False

    @property
    def tail(self) -> str:
        return self.output[-OUTPUT_TAIL:]


def run_command(command: str, cwd: Path, timeout: int) -> CommandResult:
    """Run a TRUSTED command (from crew.yaml or auto-detection, never from an LLM)."""
    try:
        proc = subprocess.run(  # noqa: S602 - trusted config; shell needed for npm.cmd on Windows
            command, cwd=str(cwd), shell=True, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout,
        )
        return CommandResult(command, proc.returncode, (proc.stdout or "") + (proc.stderr or ""))
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or b"")
        text = out.decode("utf-8", "replace") if isinstance(out, bytes) else str(out)
        return CommandResult(command, 124, text, timed_out=True)


# --- command detection ----------------------------------------------------------------------


def _package_scripts(root: Path) -> dict[str, str]:
    pkg = root / "package.json"
    if not pkg.is_file():
        return {}
    try:
        return dict(json.loads(pkg.read_text(encoding="utf-8")).get("scripts", {}) or {})
    except (OSError, ValueError):
        return {}


def _node_runner(root: Path) -> str:
    if (root / "pnpm-lock.yaml").is_file():
        return "pnpm"
    if (root / "yarn.lock").is_file():
        return "yarn"
    return "npm"


def detect_setup_commands(root: Path) -> list[str]:
    if not (root / "package.json").is_file():
        return []
    if (root / "pnpm-lock.yaml").is_file():
        return ["pnpm install --frozen-lockfile"]
    if (root / "yarn.lock").is_file():
        return ["yarn install --frozen-lockfile"]
    if (root / "package-lock.json").is_file():
        return ["npm ci"]
    return ["npm install"]


def detect_verify_commands(root: Path) -> list[str]:
    cmds: list[str] = []
    scripts = _package_scripts(root)
    if scripts:
        run = _node_runner(root)
        for name in ("typecheck", "lint"):
            if name in scripts:
                cmds.append(f"{run} run {name}")
        if "typecheck" not in scripts and (root / "tsconfig.json").is_file():
            cmds.insert(0, "npx tsc --noEmit")
    if (root / "pyproject.toml").is_file() or any(root.glob("*.py")) or (root / "src").is_dir():
        py_dirs = [d for d in ("src", "app", "lib") if (root / d).is_dir() and any((root / d).rglob("*.py"))]
        if py_dirs:
            cmds.append("python -m compileall -q " + " ".join(py_dirs))
    return cmds


def detect_test_command(root: Path) -> str | None:
    scripts = _package_scripts(root)
    test = scripts.get("test", "")
    if test and "no test specified" not in test:
        return f"{_node_runner(root)} test"
    has_pytest = (root / "pytest.ini").is_file() or (root / "tests").is_dir() or (
        (root / "pyproject.toml").is_file() and "pytest" in (root / "pyproject.toml").read_text(encoding="utf-8", errors="ignore")
    )
    if has_pytest and any(root.rglob("test_*.py")):
        return "python -m pytest -q"
    return None


# --- baseline-aware build gate --------------------------------------------------------------

_POS = re.compile(r"[(:]\d+[,:]\d+\)?|:\d+(?=\D|$)")


def error_fingerprints(output: str) -> set[str]:
    """Normalise error lines (drop line/column numbers) so unrelated edits don't look like new errors."""
    out: set[str] = set()
    for line in output.splitlines():
        if re.search(r"\b(error|failed|cannot find|not found|traceback)\b", line, re.IGNORECASE):
            out.add(_POS.sub("", line.strip())[:300])
    return out


def run_verify(root: Path, commands: list[str], timeout: int) -> dict[str, dict[str, object]]:
    """Run each verify command; return {command: {code, errors:[...], timed_out}} for baseline compare."""
    result: dict[str, dict[str, object]] = {}
    for cmd in commands:
        r = run_command(cmd, root, timeout)
        result[cmd] = {"code": r.code, "errors": sorted(error_fingerprints(r.output)), "timed_out": r.timed_out,
                       "tail": r.tail}
    return result


def gate_build(current: dict[str, dict[str, object]], baseline: dict[str, dict[str, object]]) -> GateResult:
    """Pass when no command shows errors absent from the baseline and none newly broke."""
    reasons: list[str] = []
    new_total = 0
    for cmd, cur in current.items():
        base = baseline.get(cmd, {})
        new = sorted(set(cur.get("errors", [])) - set(base.get("errors", [])))  # type: ignore[call-overload]
        if cur.get("timed_out"):
            reasons.append(f"`{cmd}` timed out")
        elif new:
            new_total += len(new)
            listed = "\n  ".join(new[:15])
            reasons.append(f"`{cmd}` has {len(new)} new error(s):\n  {listed}")
        elif int(cur.get("code", 0)) != 0 and int(base.get("code", 0)) == 0:  # type: ignore[call-overload]
            tail = str(cur.get("tail", ""))[-1500:]
            reasons.append(f"`{cmd}` now fails (exit {cur.get('code')}):\n{tail}")
    return GateResult(name="build", passed=not reasons, reasons=reasons,
                      metrics={"commands": len(current), "new_errors": new_total})


# --- test gate ------------------------------------------------------------------------------


def criterion_ids(spec: TaskSpec) -> list[str]:
    """Acceptance criteria are addressed by stable ids C1..Cn in prompts and traceability rows."""
    return [f"C{i}" for i in range(1, len(spec.acceptance_criteria) + 1)]


def gate_test(report: TestReport, spec: TaskSpec, independent: CommandResult | None) -> GateResult:
    """metrics['kind'] tells the pipeline who must act: failure -> Dev, coverage -> Test, blocked -> stop."""
    failure: list[str] = []
    coverage: list[str] = []
    if report.status == "blocked":
        return GateResult(name="test", passed=False, metrics={"kind": "blocked"},
                          reasons=[f"Test agent blocked: {report.blocked_reason or report.summary}"])
    if report.status == "fail" or report.failed > 0:
        failure.append(f"{report.failed} test(s) failing per the Test agent's report")
    if report.passed == 0:
        coverage.append("no passing tests were reported")
    covered = {row.criterion.strip().upper() for row in report.traceability if row.tests}
    missing = [cid for cid in criterion_ids(spec) if cid not in covered]
    if report.uncovered_criteria or missing:
        names = sorted(set(missing) | {c.strip().upper() for c in report.uncovered_criteria})
        coverage.append("acceptance criteria without a test: " + ", ".join(names[:20]))
    if report.flaky:
        coverage.append("flaky tests (non-deterministic): " + ", ".join(report.flaky[:10]))
    metrics: dict[str, object] = {"passed": report.passed, "failed": report.failed,
                                  "criteria": len(spec.acceptance_criteria)}
    if independent is None:
        metrics["independent_rerun"] = "none (no test command detected)"
    else:
        metrics["independent_rerun"] = f"exit {independent.code}"
        if independent.code != 0:
            failure.append(
                f"independent re-run `{independent.command}` failed (exit {independent.code}):\n"
                f"{independent.tail[-1500:]}"
            )
    metrics["kind"] = "failure" if failure else ("coverage" if coverage else "ok")
    reasons = failure + coverage
    return GateResult(name="test", passed=not reasons, reasons=reasons, metrics=metrics)

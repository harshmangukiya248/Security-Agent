"""Builds the AgentRequest for the Dev and Test stages (prompt, policy, tools, skills, schema)."""

from __future__ import annotations

from importlib import resources
from pathlib import Path

from buildcrew.agents.base import AgentRequest, skills_root
from buildcrew.config import AgentStageCfg, CrewConfig
from buildcrew.contracts import DevReport, RunState, TaskSpec, TestReport
from buildcrew.orchestrator.gates import criterion_ids
from buildcrew.sandbox.policy import dev_policy, qa_policy
from buildcrew.tracing.recorder import StageRecorder

CODE_TOOLS = ["Read", "Write", "Edit", "MultiEdit", "Glob", "Grep", "Bash", "TodoWrite", "Skill"]
DEV_SKILLS = [
    "bc-dev:spec-to-plan", "bc-dev:follow-repo-conventions", "bc-dev:implement-incrementally",
    "bc-dev:defensive-coding", "bc-dev:safe-refactor", "bc-dev:verify-against-baseline", "bc-dev:write-dev-report",
]
TEST_SKILLS = [
    "bc-test:risk-based-test-planning", "bc-test:unit-integration-api-tests", "bc-test:e2e-browser-tests",
    "bc-test:contract-and-property-tests", "bc-test:exploratory-testing", "bc-test:manual-test-cases",
    "bc-test:flaky-and-coverage-analysis", "bc-test:bug-report-writing",
]


def load_prompt(name: str) -> str:
    return resources.files("buildcrew.agents").joinpath("prompts", f"{name}.md").read_text(encoding="utf-8")


def _spec_block(spec: TaskSpec) -> str:
    ids = criterion_ids(spec)
    crit = "\n".join(f"- {cid}: {text}" for cid, text in zip(ids, spec.acceptance_criteria, strict=True))
    cons = "\n".join(f"- {c}" for c in spec.constraints) or "- (none given)"
    return (
        f"# Task: {spec.title}\n\n## Goal\n{spec.goal}\n\n## Acceptance criteria\n{crit}\n\n"
        f"## Constraints\n{cons}\n" + (f"\n## Notes\n{spec.notes}\n" if spec.notes else "")
    )


def dev_prompt(state: RunState, previous: DevReport | None) -> str:
    parts = [_spec_block(state.task)]
    if previous:
        parts.append(
            "## Your previous report (this is a fix iteration)\n" + previous.model_dump_json(indent=2)
        )
    if state.feedback:
        parts.append("## FEEDBACK TO ADDRESS (fix root causes in production code)\n" + state.feedback)
    parts.append("Begin. Finish with the JSON report.")
    return "\n\n".join(parts)


def qa_prompt(state: RunState, dev: DevReport, stat: str, diff: str, iteration: int) -> str:
    handoff = {"summary": dev.summary, "files_changed": dev.files_changed, "how_to_run": dev.how_to_run}
    parts = [
        _spec_block(state.task),
        "## Dev handoff (summary only; you do not get Dev's reasoning)\n" + str(handoff),
        f"## Diff stat vs base\n{stat}",
        f"## Diff (may be truncated; read the files for full context)\n```diff\n{diff}\n```",
    ]
    if state.test_files:
        parts.append(
            "## Existing tests from earlier iterations\n" + "\n".join(f"- {p}" for p in state.test_files)
            + "\nRe-validate them against the current code. Update them only if the criteria require it; "
            "never weaken them."
        )
    if iteration > 1 and state.feedback:
        parts.append("## Context from the pipeline\n" + state.feedback)
    parts.append("Begin. Finish with the JSON report.")
    return "\n\n".join(parts)


def _plugin(name: str) -> Path:
    return skills_root() / name


def build_dev_request(
    cfg: CrewConfig, state: RunState, previous: DevReport | None, recorder: StageRecorder | None
) -> AgentRequest:
    sc: AgentStageCfg = cfg.dev
    root = Path(state.worktree)
    system = load_prompt("dev")
    return AgentRequest(
        stage="dev", cwd=root, system_prompt=system, prompt=dev_prompt(state, previous), model=sc.model,
        allowed_tools=CODE_TOOLS, policy=dev_policy(root, protected=set(state.test_files)),
        schema=DevReport.model_json_schema(), max_turns=sc.budget.max_turns, max_usd=sc.budget.max_usd,
        timeout_s=sc.budget.timeout_s, setting_sources=list(sc.setting_sources), plugin_dir=_plugin("dev"),
        skills=DEV_SKILLS, recorder=recorder, sandbox=cfg.sandbox,
    )


def build_test_request(
    cfg: CrewConfig, state: RunState, dev: DevReport, stat: str, diff: str, iteration: int,
    recorder: StageRecorder | None,
) -> AgentRequest:
    sc: AgentStageCfg = cfg.test
    root = Path(state.worktree)
    system = load_prompt("test")
    return AgentRequest(
        stage="test", cwd=root, system_prompt=system, prompt=qa_prompt(state, dev, stat, diff, iteration),
        model=sc.model, allowed_tools=CODE_TOOLS, policy=qa_policy(root),
        schema=TestReport.model_json_schema(), max_turns=sc.budget.max_turns, max_usd=sc.budget.max_usd,
        timeout_s=sc.budget.timeout_s, setting_sources=list(sc.setting_sources), plugin_dir=_plugin("test"),
        skills=TEST_SKILLS, recorder=recorder, sandbox=cfg.sandbox,
    )

"""Agent runner abstraction: one bounded Claude Agent SDK session per stage.

`SdkAgentRunner` talks to the real SDK; `FakeAgentRunner` (tests) replays scripted outcomes so the
whole pipeline is testable with zero API cost.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from buildcrew.sandbox.policy import ToolPolicy, make_pre_tool_hook
from buildcrew.tracing.recorder import StageRecorder

SENSITIVE_ENV = ("BUILDCREW_TRACING_KEY", "BUILDCREW_TRACE_ENDPOINT")
NEVER_TOOLS = ["WebFetch", "WebSearch", "Task", "Agent"]  # no exfil channel, no unsupervised subagents


def skills_root() -> Path:
    env = os.environ.get("BUILDCREW_SKILLS_DIR")
    return Path(env) if env else Path(__file__).resolve().parents[3] / "skills"


@dataclass
class AgentRequest:
    stage: str
    cwd: Path
    system_prompt: str
    prompt: str
    model: str
    allowed_tools: list[str]
    policy: ToolPolicy
    schema: dict[str, Any]
    max_turns: int
    max_usd: float
    timeout_s: int
    setting_sources: list[str] = field(default_factory=list)
    plugin_dir: Path | None = None
    skills: list[str] = field(default_factory=list)
    recorder: StageRecorder | None = None
    sandbox: bool = False


@dataclass
class AgentResult:
    ok: bool
    output: dict[str, Any] | None = None
    text: str = ""
    cost_usd: float = 0.0
    turns: int = 0
    session_id: str = ""
    error: str = ""
    stop_reason: str = ""


class AgentRunner(Protocol):
    async def run(self, req: AgentRequest) -> AgentResult: ...


def parse_json_text(text: str) -> dict[str, Any] | None:
    """Fallback when structured output is absent: take the last JSON object in the text."""
    fenced = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    candidates = fenced or re.findall(r"(\{.*\})", text, re.DOTALL)
    for cand in reversed(candidates):
        try:
            value = json.loads(cand)
        except ValueError:
            continue
        if isinstance(value, dict):
            return value
    return None


class SdkAgentRunner:
    """Runs one stage through the real Claude Agent SDK with hook-enforced tool policy."""

    async def run(self, req: AgentRequest) -> AgentResult:
        from claude_agent_sdk import ClaudeAgentOptions, HookMatcher, ResultMessage, query

        rec = req.recorder
        stderr_tail: list[str] = []
        hook = make_pre_tool_hook(req.policy, rec.on_denied if rec else None)
        kwargs: dict[str, Any] = {}
        if req.plugin_dir and req.plugin_dir.is_dir():
            kwargs["plugins"] = [{"type": "local", "path": str(req.plugin_dir)}]
            kwargs["skills"] = req.skills
        if req.sandbox:
            kwargs["sandbox"] = {"enabled": True}
        options = ClaudeAgentOptions(
            system_prompt=req.system_prompt,
            cwd=str(req.cwd),
            model=req.model,
            allowed_tools=req.allowed_tools,
            disallowed_tools=NEVER_TOOLS,
            permission_mode="dontAsk",
            setting_sources=list(req.setting_sources),
            max_turns=req.max_turns,
            max_budget_usd=req.max_usd,
            output_format={"type": "json_schema", "schema": req.schema},
            hooks={"PreToolUse": [HookMatcher(matcher=None, hooks=[hook])]},
            env={k: "" for k in SENSITIVE_ENV},  # the agent must not be able to read the tracing key
            stderr=lambda line: stderr_tail.append(line[:300]) if len(stderr_tail) < 60 else None,
            **kwargs,
        )

        result: ResultMessage | None = None

        async def consume() -> None:
            nonlocal result
            async for msg in query(prompt=req.prompt, options=options):
                if rec:
                    rec.on_message(msg)
                if isinstance(msg, ResultMessage):
                    result = msg

        error = ""
        try:
            await asyncio.wait_for(consume(), timeout=req.timeout_s)
        except TimeoutError:
            error = f"stage timed out after {req.timeout_s}s"
        except Exception as exc:  # noqa: BLE001 - surface as a stage failure, never crash the run
            error = f"{type(exc).__name__}: {exc}"
            if stderr_tail:
                error += " | stderr: " + " / ".join(stderr_tail[-5:])
        finally:
            if rec:
                rec.finish()

        if result is None:
            return AgentResult(ok=False, error=error or "no result message from the SDK")
        output = result.structured_output if isinstance(result.structured_output, dict) else None
        if output is None and result.result:
            output = parse_json_text(result.result)
        err = error
        if result.is_error:
            detail = (result.errors or [None])[0] if getattr(result, "errors", None) else None
            why = result.terminal_reason or result.stop_reason
            err = err or f"agent ended with error ({result.subtype}; {why}) {detail or ''}".strip()
        elif output is None and not err:
            err = "agent finished without schema-valid output"
        return AgentResult(
            ok=not err and output is not None, output=output, text=result.result or "",
            cost_usd=float(result.total_cost_usd or 0.0), turns=int(result.num_turns or 0),
            session_id=result.session_id or "", error=err, stop_reason=str(result.stop_reason or ""),
        )


ScriptedBehavior = Callable[[AgentRequest], Awaitable[AgentResult] | AgentResult]


class FakeAgentRunner:
    """Test double: `script[stage]` is a callable (or list of callables consumed in order)."""

    def __init__(self, script: dict[str, ScriptedBehavior | list[ScriptedBehavior]]) -> None:
        self.script = {k: (list(v) if isinstance(v, list) else v) for k, v in script.items()}
        self.calls: list[AgentRequest] = []

    async def run(self, req: AgentRequest) -> AgentResult:
        self.calls.append(req)
        entry = self.script[req.stage]
        fn = entry.pop(0) if isinstance(entry, list) else entry
        out = fn(req)
        return await out if asyncio.iscoroutine(out) else out  # type: ignore[return-value]

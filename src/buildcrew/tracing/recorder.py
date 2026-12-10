"""Turns the Claude Agent SDK message stream into spans.

The SDK drives the Claude Code CLI as a subprocess, so provider auto-instrumentation cannot see
the model calls. We rebuild them from the stream instead:
  AssistantMessage -> one LLM span (model, per-call token usage, output text)
  ToolUseBlock / ToolResultBlock -> one tool span (input, output, status)
  ResultMessage -> stage totals (cost, turns, per-model usage)
Timing is approximate (stream arrival time), token counts and I/O are exact.
"""

from __future__ import annotations

import json
import time
from typing import Any

from claude_agent_sdk import (
    AssistantMessage,
    ResultMessage,
    TextBlock,
    ToolResultBlock,
    ToolUseBlock,
    UserMessage,
)
from opentelemetry import trace
from opentelemetry.trace import Span, StatusCode

from buildcrew.tracing.otel import Tracing, safe_value


class StageRecorder:
    def __init__(self, tracing: Tracing, stage_span: Span, *, system_prompt: str = "", prompt: str = "") -> None:
        self.t = tracing
        self.stage_span = stage_span
        self.ctx = trace.set_span_in_context(stage_span)
        self.system_prompt = system_prompt
        self.prompt = prompt
        self._tools: dict[str, Span] = {}
        self._last_ns = time.time_ns()
        self._first_llm = True
        self.llm_calls = 0
        self.tool_calls = 0
        self.denied = 0

    # -- stream ingestion ------------------------------------------------------------------
    def on_message(self, msg: Any) -> None:
        if isinstance(msg, AssistantMessage):
            self._on_assistant(msg)
        elif isinstance(msg, UserMessage):
            self._on_user(msg)
        elif isinstance(msg, ResultMessage):
            self._on_result(msg)

    def _parent_ctx(self, parent_tool_use_id: str | None) -> Any:
        parent = self._tools.get(parent_tool_use_id or "")
        return trace.set_span_in_context(parent) if parent else self.ctx

    def _on_assistant(self, msg: AssistantMessage) -> None:
        ctx = self._parent_ctx(msg.parent_tool_use_id)
        text = "\n".join(b.text for b in msg.content if isinstance(b, TextBlock)).strip()
        tool_uses = [b for b in msg.content if isinstance(b, ToolUseBlock)]
        usage = msg.usage or {}
        now = time.time_ns()

        span = self.t.tracer.start_span("llm.call", context=ctx, start_time=self._last_ns)
        attrs: dict[str, Any] = {
            "traceloop.span.kind": "llm",
            "gen_ai.system": "anthropic",
            "gen_ai.operation.name": "chat",
            "gen_ai.request.model": msg.model,
            "gen_ai.response.model": msg.model,
            "gen_ai.usage.input_tokens": usage.get("input_tokens"),
            "gen_ai.usage.output_tokens": usage.get("output_tokens"),
            "gen_ai.usage.cache_read_input_tokens": usage.get("cache_read_input_tokens"),
            "gen_ai.usage.cache_creation_input_tokens": usage.get("cache_creation_input_tokens"),
            "gen_ai.response.finish_reasons": json.dumps([msg.stop_reason]) if msg.stop_reason else None,
            "gen_ai.output.messages": json.dumps(
                [{"role": "assistant", "content": text or f"[tool calls: {', '.join(b.name for b in tool_uses)}]"}]
            ),
        }
        if self._first_llm and self.prompt:
            attrs["gen_ai.input.messages"] = json.dumps(
                [{"role": "system", "content": self.system_prompt[:3000]}, {"role": "user", "content": self.prompt}]
            )
        self._first_llm = False
        self.t.set_attrs(span, attrs)
        if msg.error:
            span.set_status(StatusCode.ERROR, safe_value(str(msg.error), 300))
        span.end(end_time=now)
        self.llm_calls += 1

        for block in tool_uses:
            tool = self.t.tracer.start_span(f"tool.{block.name}", context=ctx, start_time=now)
            self.t.set_attrs(tool, {
                "traceloop.span.kind": "tool",
                "gen_ai.tool.name": block.name,
                "gen_ai.tool.call.id": block.id,
                "traceloop.entity.input": block.input,
            })
            self._tools[block.id] = tool
            self.tool_calls += 1
        self._last_ns = now

    def _on_user(self, msg: UserMessage) -> None:
        if not isinstance(msg.content, list):
            return
        now = time.time_ns()
        for block in msg.content:
            if not isinstance(block, ToolResultBlock):
                continue
            span = self._tools.pop(block.tool_use_id, None)
            if span is None:
                continue
            content = block.content
            if isinstance(content, list):
                content = "\n".join(str(c.get("text", c)) if isinstance(c, dict) else str(c) for c in content)
            self.t.set_attrs(span, {"traceloop.entity.output": content})
            if block.is_error:
                span.set_status(StatusCode.ERROR, safe_value(str(content), 300))
                if "BuildCrew policy" in str(content):
                    self.denied += 1
                    span.set_attribute("crew.policy_denied", True)
            span.end(end_time=now)
        self._last_ns = now

    def _on_result(self, msg: ResultMessage) -> None:
        attrs: dict[str, Any] = {
            "crew.cost_usd": msg.total_cost_usd,
            "crew.turns": msg.num_turns,
            "crew.sdk_duration_ms": msg.duration_ms,
            "crew.stop_reason": msg.stop_reason,
            "crew.is_error": msg.is_error,
            "crew.session_id": msg.session_id,
        }
        if msg.model_usage:
            attrs["crew.model_usage"] = msg.model_usage
        self.t.set_attrs(self.stage_span, attrs)

    # -- policy events ---------------------------------------------------------------------
    def on_denied(self, tool: str, reason: str) -> None:
        self.stage_span.add_event("policy.denied", self.t.attrs({"tool": tool, "reason": reason}))

    def finish(self) -> None:
        """End dangling tool spans (e.g. aborted by a timeout) as errors."""
        now = time.time_ns()
        for span in self._tools.values():
            span.set_status(StatusCode.ERROR, "no result (stage ended first)")
            span.end(end_time=now)
        self._tools.clear()
        self.t.set_attrs(self.stage_span, {
            "crew.llm_calls": self.llm_calls, "crew.tool_calls": self.tool_calls,
            "crew.policy_denials": self.denied,
        })

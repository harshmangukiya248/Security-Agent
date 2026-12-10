# ADR 0001: Claude Agent SDK spike (Phase 0)

Date: 2026-12-03. Status: accepted.

## Questions and findings

| Question | Finding (claude-agent-sdk 0.2.189, Python 3.11) |
|---|---|
| Can we get per-call token usage and tool I/O for tracing? | Yes. `AssistantMessage` carries `model` and `usage` per model call; `ToolUseBlock` and `ToolResultBlock` carry tool input/output; `ResultMessage` carries `total_cost_usd`, `num_turns`, `model_usage`. Spans are built from the message stream (`tracing/recorder.py`); hooks are used only for policy. |
| Will provider auto-instrumentation (Traceloop) see the calls? | No: the SDK drives the Claude Code CLI as a subprocess. Hence manual spans. |
| Can each agent have its own skills? | Yes: local plugins (`plugins=[{"type":"local","path":...}]`) with `skills=["plugin:skill", ...]` as a context filter. One plugin per agent (`skills/dev`, `skills/test`, `skills/security`). |
| Can we enforce tool policy in code? | Yes: `HookMatcher` PreToolUse hooks returning `permissionDecision: "deny"`, combined with `permission_mode="dontAsk"` and an allow-list. |
| Structured handoffs? | `output_format={"type":"json_schema","schema":...}` returns `ResultMessage.structured_output`; text-JSON fallback implemented. |
| Budgets? | `max_turns`, `max_budget_usd`, plus our own wall-clock timeout and a run-level cap. |
| What does AgentHub's receiver map? | Read from `lib/tracing/otlp/map.ts`: `gen_ai.*` model/token/message attributes, `gen_ai.tool.name` / `traceloop.span.kind=tool` for tools, `traceloop.entity.input/output`; cost is estimated server-side (not emitted by SDKs), so we also record `crew.cost_usd`. Endpoint `<base>/v1/traces`, `Authorization: Bearer tk_...`. |
| Does a real OTLP export reach an endpoint correctly? | Verified against a local HTTP sink in `tests/test_tracing.py` (path, bearer header, protobuf body). Not yet verified against the real AgentHub (needs the user's key): `buildcrew trace-check`. |
| Does a real model run work end to end? | The SDK accepted every option and launched the CLI, but the Claude login in the build environment had expired ("Failed to authenticate"), so no model call completed. The failure path (error result, ERROR spans, clear hint) is verified. Run `buildcrew doctor --live` after `claude auth login` to confirm. |

## Decisions
- Python + Claude Agent SDK; OpenTelemetry SDK with OTLP/HTTP exporter plus a synchronous JSONL audit exporter.
- The orchestrator owns all git writes; agents cannot commit, push or change config.
- Subagents (`Task`/`Agent` tools) and web tools are disabled for all agents (hook coverage of subagents is unverified; web is an exfiltration channel).
- Repo-local Claude settings are loaded for Dev/Test (user's own repo) but never for Security (scanned repos are untrusted).

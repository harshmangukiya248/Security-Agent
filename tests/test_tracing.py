import json
from pathlib import Path

from claude_agent_sdk import (
    AssistantMessage,
    ResultMessage,
    TextBlock,
    ToolResultBlock,
    ToolUseBlock,
    UserMessage,
)
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode

from buildcrew.config import TracingCfg
from buildcrew.tracing.otel import JsonlSpanExporter, Tracing, safe_value
from buildcrew.tracing.recorder import StageRecorder

FAKE_KEY = "sk-ant-" + "Q" * 40


def make(tmp_path: Path | None = None) -> tuple[Tracing, InMemorySpanExporter]:
    mem = InMemorySpanExporter()
    return Tracing(TracingCfg(), run_dir=tmp_path, exporters=[mem], install_global=False), mem


def test_safe_value_redacts_and_truncates() -> None:
    assert FAKE_KEY not in str(safe_value(f"token {FAKE_KEY}"))
    assert FAKE_KEY not in str(safe_value({"k": FAKE_KEY}))
    out = str(safe_value("x" * 100, max_chars=10))
    assert out.startswith("x" * 10) and "truncated" in out
    assert safe_value(5) == 5 and safe_value(None) is None and safe_value(True) is True


def test_recorder_builds_llm_and_tool_spans(tmp_path: Path) -> None:
    t, mem = make(tmp_path)
    with t.span("crew.run", "workflow"), t.span("stage.dev", "agent") as stage:
        rec = StageRecorder(t, stage, system_prompt="sys", prompt="do it")
        rec.on_message(AssistantMessage(
            content=[TextBlock(text="reading"), ToolUseBlock(id="t1", name="Read", input={"file_path": "a.ts", "k": FAKE_KEY})],
            model="claude-x", usage={"input_tokens": 100, "output_tokens": 20, "cache_read_input_tokens": 5},
            stop_reason="tool_use"))
        rec.on_message(UserMessage(content=[ToolResultBlock(tool_use_id="t1", content="file text", is_error=False)]))
        rec.on_message(AssistantMessage(content=[TextBlock(text="all done")], model="claude-x",
                                        usage={"input_tokens": 120, "output_tokens": 8}))
        rec.on_message(ResultMessage(subtype="success", duration_ms=10, duration_api_ms=9, is_error=False,
                                     num_turns=2, session_id="s1", total_cost_usd=0.12))
        rec.finish()
    spans = {s.name: s for s in mem.get_finished_spans()}
    llm = [s for s in mem.get_finished_spans() if s.name == "llm.call"]
    assert len(llm) == 2
    first = llm[0].attributes
    assert first["gen_ai.usage.input_tokens"] == 100 and first["gen_ai.usage.output_tokens"] == 20
    assert first["gen_ai.usage.cache_read_input_tokens"] == 5
    assert first["gen_ai.request.model"] == "claude-x" and first["gen_ai.system"] == "anthropic"
    assert "do it" in first["gen_ai.input.messages"]
    assert "gen_ai.input.messages" not in llm[1].attributes  # prompt only on the first call
    assert json.loads(llm[1].attributes["gen_ai.output.messages"])[0]["content"] == "all done"
    tool = spans["tool.Read"]
    assert tool.attributes["gen_ai.tool.name"] == "Read" and tool.attributes["traceloop.span.kind"] == "tool"
    assert tool.attributes["traceloop.entity.output"] == "file text"
    assert FAKE_KEY not in tool.attributes["traceloop.entity.input"]
    assert tool.parent.span_id == spans["stage.dev"].context.span_id
    stage_attrs = spans["stage.dev"].attributes
    assert stage_attrs["crew.cost_usd"] == 0.12 and stage_attrs["crew.llm_calls"] == 2 and stage_attrs["crew.tool_calls"] == 1


def test_error_results_and_policy_denials_are_marked() -> None:
    t, mem = make()
    with t.span("stage.dev", "agent") as stage:
        rec = StageRecorder(t, stage)
        rec.on_message(AssistantMessage(content=[ToolUseBlock(id="a", name="Bash", input={"command": "cat .env"})],
                                        model="m"))
        rec.on_message(UserMessage(content=[ToolResultBlock(
            tool_use_id="a", content="BuildCrew policy: command blocked", is_error=True)]))
        rec.on_denied("Bash", "command blocked")
        rec.finish()
    bash = next(s for s in mem.get_finished_spans() if s.name == "tool.Bash")
    assert bash.status.status_code == StatusCode.ERROR and bash.attributes["crew.policy_denied"] is True
    stage_span = next(s for s in mem.get_finished_spans() if s.name == "stage.dev")
    assert stage_span.attributes["crew.policy_denials"] == 1
    assert any(e.name == "policy.denied" for e in stage_span.events)


def test_dangling_tool_spans_are_closed_as_errors() -> None:
    t, mem = make()
    with t.span("stage.dev", "agent") as stage:
        rec = StageRecorder(t, stage)
        rec.on_message(AssistantMessage(content=[ToolUseBlock(id="z", name="Edit", input={})], model="m"))
        rec.finish()
    tool = next(s for s in mem.get_finished_spans() if s.name == "tool.Edit")
    assert tool.status.status_code == StatusCode.ERROR


def test_span_context_manager_records_exceptions() -> None:
    t, mem = make()
    try:
        with t.span("boom", "task"):
            raise ValueError("bad")
    except ValueError:
        pass
    s = mem.get_finished_spans()[0]
    assert s.status.status_code == StatusCode.ERROR and any(e.name == "exception" for e in s.events)


def test_jsonl_audit_trail(tmp_path: Path) -> None:
    t, _ = make(tmp_path)
    with t.span("a", "task", {"k": f"v {FAKE_KEY}"}):
        pass
    lines = (tmp_path / "spans.jsonl").read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[0])
    assert rec["name"] == "a" and FAKE_KEY not in lines[0] and rec["parent_id"] is None
    assert isinstance(JsonlSpanExporter(tmp_path / "x.jsonl"), JsonlSpanExporter)


def test_export_status_messages(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.delenv("BUILDCREW_TRACE_ENDPOINT", raising=False)
    monkeypatch.delenv("BUILDCREW_TRACING_KEY", raising=False)
    t = Tracing(TracingCfg(), install_global=False)
    assert not t.endpoint_configured and "OFF" in t.shutdown()


def test_otlp_export_reaches_endpoint_with_bearer_and_path(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Real HTTP round trip against a local sink: path, auth header and a non-empty OTLP body."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    seen: list[dict[str, object]] = []

    class Sink(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            seen.append({"path": self.path, "auth": self.headers.get("Authorization"),
                         "ctype": self.headers.get("Content-Type"), "size": len(body)})
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"")

        def log_message(self, *a: object) -> None:
            return None

    server = HTTPServer(("127.0.0.1", 0), Sink)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    key = "tk_test_" + "0" * 48
    monkeypatch.setenv("BUILDCREW_TRACE_ENDPOINT", f"http://127.0.0.1:{server.server_port}/api/")
    monkeypatch.setenv("BUILDCREW_TRACING_KEY", key)
    try:
        t = Tracing(TracingCfg(), install_global=False)
        assert t.endpoint_configured
        with t.span("crew.run", "workflow"):
            with t.span("stage.dev", "agent"):
                pass
        msg = t.shutdown()
    finally:
        server.shutdown()
    assert "OK" in msg, msg
    assert seen and seen[0]["path"] == "/api/v1/traces"
    assert seen[0]["auth"] == f"Bearer {key}"
    assert "protobuf" in str(seen[0]["ctype"]) and int(seen[0]["size"]) > 50  # type: ignore[call-overload]


def test_unreachable_endpoint_never_raises_and_is_reported(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("BUILDCREW_TRACE_ENDPOINT", "http://127.0.0.1:9/api")
    monkeypatch.setenv("BUILDCREW_TRACING_KEY", "tk_test_" + "0" * 48)
    t = Tracing(TracingCfg(), install_global=False)
    with t.span("x", "task"):
        pass
    assert "failed" in t.shutdown()

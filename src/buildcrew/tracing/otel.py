"""OpenTelemetry setup: OTLP export to AgentHub + a local JSONL audit trail.

Design rules:
- Tracing must never block or break work: export is batched, failures are counted and reported,
  and `spans.jsonl` (written synchronously) is the audit source of truth.
- Everything attached to a span passes through `safe_value` (redaction + size cap).
- AgentHub's OTLP receiver maps `gen_ai.*` / `traceloop.*` attributes; we use those names.
"""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    SimpleSpanProcessor,
    SpanExporter,
    SpanExportResult,
)
from opentelemetry.trace import Span, StatusCode
from secscout.redact import redact_text

from buildcrew.config import TracingCfg

TRACE_PATH_SUFFIX = "/v1/traces"


def safe_value(value: Any, max_chars: int = 8000) -> Any:
    """Redact secrets and cap size. Non-string scalars pass through; containers become JSON text."""
    if value is None or isinstance(value, bool | int | float):
        return value
    text = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
    text = redact_text(text)
    if len(text) > max_chars:
        text = text[:max_chars] + f"...[truncated {len(text) - max_chars} chars]"
    return text


class JsonlSpanExporter(SpanExporter):
    """Synchronous, append-only audit log of finished spans."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        try:
            with self._lock, self.path.open("a", encoding="utf-8") as fh:
                for s in spans:
                    ctx = s.get_span_context()
                    fh.write(json.dumps({
                        "trace_id": f"{ctx.trace_id:032x}", "span_id": f"{ctx.span_id:016x}",
                        "parent_id": f"{s.parent.span_id:016x}" if s.parent else None,
                        "name": s.name, "start_ns": s.start_time, "end_ns": s.end_time,
                        "status": s.status.status_code.name, "attributes": dict(s.attributes or {}),
                        "events": [{"name": e.name, "attributes": dict(e.attributes or {})} for e in s.events],
                    }, default=str, ensure_ascii=False) + "\n")
            return SpanExportResult.SUCCESS
        except OSError:
            return SpanExportResult.FAILURE

    def shutdown(self) -> None:
        return None


class CountingExporter(SpanExporter):
    """Wraps an exporter and counts failed batches so the CLI can say so honestly."""

    def __init__(self, inner: SpanExporter) -> None:
        self.inner = inner
        self.failed_batches = 0
        self.ok_batches = 0

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        try:
            result = self.inner.export(spans)
        except Exception:  # noqa: BLE001 - tracing must never raise into the run
            result = SpanExportResult.FAILURE
        if result == SpanExportResult.SUCCESS:
            self.ok_batches += 1
        else:
            self.failed_batches += 1
        return result

    def shutdown(self) -> None:
        self.inner.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return self.inner.force_flush(timeout_millis)


class Tracing:
    """Owns the TracerProvider for one process/run."""

    def __init__(
        self,
        cfg: TracingCfg,
        run_dir: Path | None = None,
        *,
        exporters: list[SpanExporter] | None = None,
        install_global: bool = True,
    ) -> None:
        self.cfg = cfg
        self.max_chars = cfg.max_attr_chars
        self.otlp: CountingExporter | None = None
        self.endpoint_configured = False
        resource = Resource.create({
            "service.name": cfg.service_name,
            "deployment.environment": cfg.environment,
        })
        self.provider = TracerProvider(resource=resource)

        if run_dir is not None:
            self.provider.add_span_processor(SimpleSpanProcessor(JsonlSpanExporter(run_dir / "spans.jsonl")))
        for exp in exporters or []:
            self.provider.add_span_processor(SimpleSpanProcessor(exp))

        endpoint = os.environ.get(cfg.endpoint_env, "").strip().rstrip("/")
        key = os.environ.get(cfg.key_env, "").strip()
        if cfg.enabled and endpoint and key and exporters is None:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

            url = endpoint if endpoint.endswith(TRACE_PATH_SUFFIX) else endpoint + TRACE_PATH_SUFFIX
            self.otlp = CountingExporter(
                OTLPSpanExporter(endpoint=url, headers={"Authorization": f"Bearer {key}"}, timeout=15)
            )
            self.provider.add_span_processor(BatchSpanProcessor(self.otlp))
            self.endpoint_configured = True

        if install_global and isinstance(trace.get_tracer_provider(), trace.ProxyTracerProvider):
            trace.set_tracer_provider(self.provider)  # lets secscout spans join this trace
        self.tracer = self.provider.get_tracer("buildcrew")

    # -- helpers --
    def attrs(self, values: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in ((k, safe_value(x, self.max_chars)) for k, x in values.items()) if v is not None}

    def set_attrs(self, span: Span, values: dict[str, Any]) -> None:
        for k, v in self.attrs(values).items():
            span.set_attribute(k, v)

    @contextmanager
    def span(self, name: str, kind: str = "task", attributes: dict[str, Any] | None = None) -> Iterator[Span]:
        """Child of the current span. `kind` -> traceloop.span.kind (workflow|agent|task|tool)."""
        with self.tracer.start_as_current_span(name) as span:
            self.set_attrs(span, {"traceloop.span.kind": kind, **(attributes or {})})
            try:
                yield span
            except BaseException as exc:
                span.set_status(StatusCode.ERROR, safe_value(str(exc), 500))
                span.record_exception(exc)
                raise

    def flush(self) -> None:
        self.provider.force_flush(30000)

    def shutdown(self) -> str:
        """Flush + close. Returns a one-line human status about export."""
        self.provider.force_flush(30000)
        self.provider.shutdown()
        if not self.endpoint_configured:
            return "AgentHub export OFF (set BUILDCREW_TRACE_ENDPOINT and BUILDCREW_TRACING_KEY); spans saved locally."
        assert self.otlp is not None
        if self.otlp.failed_batches:
            return (f"AgentHub export had {self.otlp.failed_batches} failed batch(es); "
                    "the full trace is in spans.jsonl.")
        return f"AgentHub export OK ({self.otlp.ok_batches} batch(es))."

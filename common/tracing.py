"""Distributed tracing (§7.5) with OpenTelemetry.

* One trace per API request / scan / PR. Its id (W3C trace id, 32 hex chars) appears in every log line
  (``trace_id``), in the run record (``trace_id``) and in the ``X-Trace-Id`` response header.
* Trace context crosses services automatically: httpx calls (A2A, Azure OpenAI, GitHub) send the
  W3C ``traceparent`` header, and every FastAPI service continues the incoming trace.
* Spans are exported over OTLP/HTTP when ``OTEL_EXPORTER_OTLP_ENDPOINT`` is set (Jaeger in
  docker-compose). Without it, ids are still generated so logs can be correlated offline.
* Span attributes never contain source code, prompts or secrets (§7.12).
"""
from __future__ import annotations

import os
import threading
from contextlib import contextmanager

from opentelemetry import context as otel_context
from opentelemetry import propagate, trace  # noqa: F401  (propagate re-exported for callers)
from opentelemetry.trace import Status, StatusCode

_lock = threading.Lock()
_configured = False


def setup_tracing(service_name: str | None = None) -> None:
    """Configure the global tracer provider once per process (idempotent)."""
    global _configured
    with _lock:
        if _configured:
            return
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.sampling import ALWAYS_ON

        name = service_name or os.environ.get("SERVICE_NAME") or os.environ.get("OTEL_SERVICE_NAME") or "codeguardian"
        # 100% sampling in the project; production would use ParentBased(TraceIdRatioBased(0.1)) or similar
        provider = TracerProvider(resource=Resource.create({"service.name": name, "service.namespace": "codeguardian"}),
                                  sampler=ALWAYS_ON)
        endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
        if endpoint:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
            from opentelemetry.sdk.trace.export import BatchSpanProcessor

            provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint.rstrip("/") + "/v1/traces")))
        trace.set_tracer_provider(provider)
        try:  # outgoing httpx calls carry traceparent (A2A, Azure OpenAI, GitHub)
            from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor

            HTTPXClientInstrumentor().instrument()
        except Exception:  # pragma: no cover - optional instrumentation
            pass
        _configured = True


def instrument_app(app, service_name: str | None = None) -> None:
    """Continue incoming traces in a FastAPI app and return the trace id as ``X-Trace-Id``."""
    setup_tracing(service_name)
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

    FastAPIInstrumentor.instrument_app(app, excluded_urls="health,ui/.*")

    @app.middleware("http")
    async def _trace_header(request, call_next):
        resp = await call_next(request)
        tid = current_trace_id()
        if tid:
            resp.headers["X-Trace-Id"] = tid
        return resp


tracer = trace.get_tracer("codeguardian")
# exceptions used for control flow, not failures (LangGraph interrupt = waiting for human review)
_CONTROL_FLOW = {"GraphInterrupt", "NodeInterrupt", "Interrupt", "ParentCommand", "GeneratorExit"}


def current_trace_id() -> str | None:
    ctx = trace.get_current_span().get_span_context()
    return format(ctx.trace_id, "032x") if ctx.is_valid else None


def current_span_id() -> str | None:
    ctx = trace.get_current_span().get_span_context()
    return format(ctx.span_id, "016x") if ctx.is_valid else None


def inject_carrier() -> dict:
    """W3C trace context of the current span, to store in workflow state (survives thread hops)."""
    carrier: dict = {}
    propagate.inject(carrier)
    return carrier


@contextmanager
def span(name: str, carrier: dict | None = None, **attributes):
    """Start a span (optionally as a child of a stored carrier); record exceptions and mark errors."""
    token = otel_context.attach(propagate.extract(carrier)) if carrier else None
    try:
        with tracer.start_as_current_span(name, record_exception=False, set_status_on_exception=False) as s:
            for k, v in attributes.items():
                if v is not None:
                    s.set_attribute(k, v)
            try:
                yield s
            except BaseException as e:
                if type(e).__name__ in _CONTROL_FLOW:  # e.g. LangGraph pausing for a human reviewer
                    s.add_event("interrupted", {"reason": type(e).__name__})
                else:
                    s.record_exception(e)
                    s.set_status(Status(StatusCode.ERROR, f"{type(e).__name__}: {str(e)[:200]}"))
                raise
    finally:
        if token is not None:
            otel_context.detach(token)


def mark_error(s, message: str, code: str | None = None) -> None:
    """Flag a span as failed (shows red in Jaeger) without raising."""
    s.set_status(Status(StatusCode.ERROR, message[:200]))
    if code:
        s.set_attribute("cg.error_code", code)
    s.add_event("error", {"message": message[:500], **({"cg.error_code": code} if code else {})})

"""Prometheus metrics (§7.3 telemetry catalogue, Prometheus naming: dots become underscores).

Every service exposes these on a separate, internal-only port (``METRICS_PORT``, 9464 in
docker-compose) so the public API port never serves telemetry. Label values are always taken
from small fixed sets: never put a scan id, repository, file path, prompt or secret in a label.
"""
from __future__ import annotations

import contextvars
import re
import threading
import time
from contextlib import contextmanager

from prometheus_client import Counter, Gauge, Histogram, start_http_server

from common.logging_utils import get_logger

log = get_logger("metrics")

# which agent the current code is running for (labels LLM / tool metrics)
current_agent: contextvars.ContextVar[str] = contextvars.ContextVar("current_agent", default="orchestrator")

_MS = (50, 100, 250, 500, 1000, 2500, 5000, 10_000, 30_000, 60_000, 120_000, 300_000, 600_000, 1_200_000, 1_800_000)
_LLM_MS = (250, 500, 1000, 2000, 4000, 8000, 15_000, 30_000, 60_000, 120_000)

SCANS = Counter("cg_scans", "Scans finished", ["mode", "status"])  # exported as cg_scans_total
SCANS_IN_PROGRESS = Gauge("cg_scans_in_progress", "Scans currently running", ["mode"])
SCAN_DURATION = Histogram("cg_scan_duration_ms", "End-to-end scan duration (ms)", ["mode"], buckets=_MS)
STEP_DURATION = Histogram("cg_step_duration_ms", "Workflow step duration (ms)", ["agent", "step"], buckets=_MS)
FINDINGS = Counter("cg_findings", "Validated findings reported", ["severity", "category"])
FINDING_CHANGES = Counter("cg_finding_changes", "Findings new / still open / fixed since the last scan", ["status"])
VALIDATOR_REJECTED = Counter("cg_validator_rejected", "Candidate findings rejected by the validator", ["reason"])
REPORT_VALIDATION = Counter("cg_report_validation", "Report validation results", ["result"])
PR_DECISIONS = Counter("cg_pr_decisions", "Gate decisions", ["decision"])
PR_TIME_TO_DECISION = Histogram("cg_pr_time_to_decision_ms", "PR received -> gate decision (ms)", buckets=_MS)
LLM_TOKENS = Counter("cg_llm_tokens", "LLM tokens used", ["deployment", "kind", "agent"])
LLM_LATENCY = Histogram("cg_llm_latency_ms", "LLM call latency (ms)", ["deployment", "agent"], buckets=_LLM_MS)
LLM_CALLS = Counter("cg_llm_calls", "LLM calls", ["deployment", "agent", "status"])
LLM_ERRORS = Counter("cg_llm_errors", "LLM call errors", ["code"])
TOOL_CALLS = Counter("cg_tool_calls", "Analysis tool calls", ["tool", "status"])
TOOL_DURATION = Histogram("cg_tool_duration_ms", "Analysis tool duration (ms)", ["tool"], buckets=_MS)
RETRIES = Counter("cg_retries", "Retries of transient failures", ["component", "error_code"])
RAG_LATENCY = Histogram("cg_rag_latency_ms", "Retrieval latency (ms)", ["index"], buckets=_LLM_MS)
RAG_EMPTY = Counter("cg_rag_empty", "Retrievals that returned no passages", ["index"])
WEBHOOK_EVENTS = Counter("cg_webhook_events", "GitHub webhook deliveries", ["event", "outcome"])
FEEDBACK = Counter("cg_feedback", "Developer feedback on findings", ["type"])
ERRORS = Counter("cg_errors", "Classified errors (error taxonomy §7.9)", ["code"])
HTTP_REQUESTS = Counter("cg_http_requests", "HTTP requests served", ["method", "route", "status"])
HTTP_DURATION = Histogram("cg_http_request_duration_ms", "HTTP request duration (ms)", ["route"],
                          buckets=(5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10_000, 60_000, 300_000))

_KNOWN_WEBHOOK_EVENTS = {"pull_request", "ping", "push", "check_run", "check_suite"}


def webhook_event_label(event: str | None) -> str:
    return event if event in _KNOWN_WEBHOOK_EVENTS else "other"


def classify_error(message: str) -> str:
    """Map an error message to the §7.9 error taxonomy code (bounded label set)."""
    m = (message or "").lower()
    if "time budget" in m or ("timeout" in m and "scan" in m):
        return "SCAN_TIMEOUT"
    if "token budget" in m:
        return "BUDGET_EXCEEDED"
    if "a2a" in m or "connection refused" in m or "connecterror" in m:
        return "A2A_UNREACHABLE"
    if "report validation failed" in m or "validate_report" in m:
        return "VALIDATION_FAILED"
    if "429" in m or "rate limit" in m:
        return "LLM_RATE_LIMIT"
    if "content_filter" in m or "content filter" in m:
        return "LLM_CONTENT_FILTER"
    if "repository not found" in m or "clone" in m or "prepare_repo" in m:
        return "REPO_ERROR"
    if "github" in m or "pr data" in m:
        return "GITHUB_API_ERROR"
    if "not configured" in m or ("missing" in m and "config" in m):
        return "CONFIG_ERROR"
    if "timed out" in m or "timeout" in m:
        return "TOOL_TIMEOUT"
    return "INTERNAL_ERROR"


def llm_error_code(exc: BaseException) -> str:
    name = type(exc).__name__.lower()
    text = str(exc).lower()
    if "ratelimit" in name or "429" in text:
        return "429"
    if "timeout" in name or "timed out" in text:
        return "timeout"
    if "content_filter" in text or "content management policy" in text:
        return "content_filter"
    if "notfound" in name or "404" in text or "deploymentnotfound" in text:
        return "not_found"  # e.g. wrong deployment name (drill scenario 2)
    if "authentication" in name or "permission" in name or "401" in text or "403" in text:
        return "auth"
    return "other"


_LLM_ERROR_TAXONOMY = {"429": "LLM_RATE_LIMIT", "timeout": "LLM_TIMEOUT", "content_filter": "LLM_CONTENT_FILTER",
                       "not_found": "CONFIG_ERROR", "auth": "CONFIG_ERROR", "other": "LLM_ERROR"}


@contextmanager
def timed(hist: Histogram, **labels):
    t0 = time.perf_counter()
    try:
        yield
    finally:
        hist.labels(**labels).observe((time.perf_counter() - t0) * 1000)


# ---------------------------------------------------------------- LLM callback
def llm_callback(deployment: str):
    """LangChain callback that records tokens, latency and errors for every chat-model call."""
    from langchain_core.callbacks import BaseCallbackHandler

    class _LLMMetrics(BaseCallbackHandler):
        def __init__(self):
            self._t0: dict = {}

        def on_chat_model_start(self, serialized, messages, *, run_id, **kw):
            self._t0[run_id] = time.perf_counter()

        def on_llm_start(self, serialized, prompts, *, run_id, **kw):
            self._t0[run_id] = time.perf_counter()

        def _elapsed(self, run_id) -> float:
            return (time.perf_counter() - self._t0.pop(run_id, time.perf_counter())) * 1000

        def on_llm_end(self, response, *, run_id, **kw):
            agent = current_agent.get()
            LLM_LATENCY.labels(deployment, agent).observe(self._elapsed(run_id))
            LLM_CALLS.labels(deployment, agent, "ok").inc()
            p, c = _token_usage(response)
            if p:
                LLM_TOKENS.labels(deployment, "prompt", agent).inc(p)
            if c:
                LLM_TOKENS.labels(deployment, "completion", agent).inc(c)

        def on_llm_error(self, error, *, run_id, **kw):
            agent = current_agent.get()
            LLM_LATENCY.labels(deployment, agent).observe(self._elapsed(run_id))
            LLM_CALLS.labels(deployment, agent, "error").inc()
            code = llm_error_code(error)
            LLM_ERRORS.labels(code).inc()
            ERRORS.labels(_LLM_ERROR_TAXONOMY[code]).inc()

    return _LLMMetrics()


def _token_usage(response) -> tuple[int, int]:
    usage = (getattr(response, "llm_output", None) or {}).get("token_usage") or {}
    p, c = usage.get("prompt_tokens", 0), usage.get("completion_tokens", 0)
    if not (p or c):
        for gens in getattr(response, "generations", []) or []:
            for g in gens:
                um = getattr(getattr(g, "message", None), "usage_metadata", None) or {}
                p += um.get("input_tokens", 0)
                c += um.get("output_tokens", 0)
    return int(p or 0), int(c or 0)


# ---------------------------------------------------------------- zero series
def _init_series() -> None:
    """Create the zero-valued series up front, so dashboards show 0 instead of "No data" and
    Prometheus increase() counts the very first event (a series that starts at 1 looks like 0)."""
    for mode in ("full", "pr"):
        SCANS_IN_PROGRESS.labels(mode)
        for status in ("ok", "failed", "timeout"):
            SCANS.labels(mode, status)
    for d in ("approve", "warn", "block", "override", "fail_closed"):
        PR_DECISIONS.labels(d)
    for r in ("approved", "defects"):
        REPORT_VALIDATION.labels(r)
    for r in ("no_evidence", "policy", "not_real", "mitigated"):
        VALIDATOR_REJECTED.labels(r)
    for sev in ("critical", "major", "minor", "info"):
        for cat in ("vulnerability", "bug", "code_smell", "error"):
            FINDINGS.labels(sev, cat)
    for st in ("new", "existing", "fixed"):
        FINDING_CHANGES.labels(st)
    for code in ("429", "timeout", "content_filter", "not_found", "auth", "other"):
        LLM_ERRORS.labels(code)
    for outcome in ("accepted", "bad_signature", "ignored", "duplicate"):
        WEBHOOK_EVENTS.labels("pull_request", outcome)
    for t in ("false_positive", "accepted_risk", "fixed"):
        FEEDBACK.labels(t)
    for code in ("SCAN_TIMEOUT", "VALIDATION_FAILED", "A2A_UNREACHABLE", "LLM_RATE_LIMIT", "LLM_ERROR",
                 "TOOL_ERROR", "TOOL_TIMEOUT", "GITHUB_API_ERROR", "WEBHOOK_BAD_SIGNATURE", "CONFIG_ERROR",
                 "REPO_ERROR", "INTERNAL_ERROR"):
        ERRORS.labels(code)
    RETRIES.labels("report", "VALIDATION_FAILED")
    RETRIES.labels("a2a", "A2A_UNREACHABLE")


_init_series()


# ---------------------------------------------------------------- HTTP + exposition
_ROUTE_ID = re.compile(r"/scan-[0-9a-f]+")


def instrument_app(app) -> None:
    """Count requests by method / route template / status class, and time them."""
    from starlette.requests import Request

    @app.middleware("http")
    async def _metrics_mw(request: Request, call_next):
        t0 = time.perf_counter()
        status = "500"
        try:
            resp = await call_next(request)
            status = str(resp.status_code)
            return resp
        finally:
            route = request.scope.get("route")
            path = getattr(route, "path", None) or ("/ui/*" if request.url.path.startswith("/ui/") else "unmatched")
            path = _ROUTE_ID.sub("/{scan_id}", path)
            HTTP_REQUESTS.labels(request.method, path, status[0] + "xx").inc()
            HTTP_DURATION.labels(path).observe((time.perf_counter() - t0) * 1000)


_started = False
_lock = threading.Lock()


def start_metrics_server(port: int) -> bool:
    """Serve /metrics on an internal port (0 = disabled). Idempotent."""
    global _started
    if not port:
        return False
    with _lock:
        if _started:
            return True
        try:
            start_http_server(port)
            _started = True
            log.info(f"prometheus metrics on :{port}/metrics")
        except OSError as e:
            log.warning(f"metrics server not started on :{port}: {e}")
        return _started

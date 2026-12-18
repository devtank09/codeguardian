"""Distributed tracing (§7.5): one trace id per request/scan, in logs, run records, response headers,
propagated over A2A, with failed steps marked as errors."""
import io
import json
import logging

import httpx
import pytest
from fastapi.testclient import TestClient
from opentelemetry import trace
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from common import tracing
from orchestrator.graph import run_scan
from orchestrator.main import app
from tests.conftest import TEST_REPO

tracing.setup_tracing("test")
_EXPORTER = InMemorySpanExporter()
trace.get_tracer_provider().add_span_processor(SimpleSpanProcessor(_EXPORTER))


@pytest.fixture
def spans():
    _EXPORTER.clear()
    yield _EXPORTER
    _EXPORTER.clear()


@pytest.fixture
def captured_logs():
    """Capture JSON log lines from every CodeGuardian logger."""
    from common.logging_utils import _JsonFormatter

    buf = io.StringIO()
    h = logging.StreamHandler(buf)
    h.setFormatter(_JsonFormatter())
    loggers = [logging.getLogger(n) for n in ("orchestrator", "orchestrator-api", "a2a", "validator", "scanner")]
    for lg in loggers:
        lg.addHandler(h)
    yield lambda: [json.loads(x) for x in buf.getvalue().splitlines() if x.startswith("{")]
    for lg in loggers:
        lg.removeHandler(h)


def test_scan_has_one_trace_id_in_header_run_record_and_logs(captured_logs):
    r = TestClient(app).post("/scans?wait=true", json={"repo": str(TEST_REPO)})
    tid = r.headers.get("X-Trace-Id")
    assert tid and len(tid) == 32
    assert r.json()["trace_id"] == tid  # stored with the run
    lines = [x for x in captured_logs() if x.get("scan_id") == r.json()["scan_id"]]
    assert lines and all(x["trace_id"] == tid for x in lines)
    assert all(len(x["span_id"]) == 16 for x in lines)


def test_failed_scan_marks_error_span_and_stores_trace(spans):
    run_scan("scan-trace-fail", "does/not/exist")
    from memory.store import get_store
    run = get_store().get_run("scan-trace-fail")
    assert run["status"] == "failed" and run["error_codes"] == ["REPO_ERROR"]
    finished = spans.get_finished_spans()
    root = next(s for s in finished if s.name == "scan.run")
    assert format(root.context.trace_id, "032x") == run["trace_id"]
    assert root.status.status_code.name == "ERROR"
    node = next(s for s in finished if s.name == "workflow.node.prepare_repo")
    assert node.status.status_code.name == "ERROR" and node.attributes["cg.error_code"] == "REPO_ERROR"
    assert node.parent.span_id == root.context.span_id  # nodes are children of scan.run
    # span attributes carry ids and codes only, never code, prompts or secrets
    for s in finished:
        for v in (s.attributes or {}).values():
            assert "password" not in str(v).lower() and "def " not in str(v)


def test_full_scan_spans_cover_every_step(spans):
    run_scan("scan-trace-ok", str(TEST_REPO))
    names = {s.name for s in spans.get_finished_spans()}
    for n in ("scan.run", "workflow.node.prepare_repo", "workflow.node.scan", "workflow.node.validate_findings",
              "workflow.node.build_report", "workflow.node.validate_report", "workflow.node.publish", "tool.call"):
        assert n in names, n
    trace_ids = {s.context.trace_id for s in spans.get_finished_spans()}
    assert len(trace_ids) == 1  # one trace for the whole scan, including fan-out threads


def test_a2a_call_propagates_trace(monkeypatch, spans):
    from common.a2a import call_agent
    from services.pr_gate.main import app as gate_app

    client = TestClient(gate_app)
    seen = {}

    class _C:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def get(self, url, **k): return client.get(httpx.URL(url).path)

        def post(self, url, **k):
            seen["traceparent"] = (k.get("headers") or {}).get("traceparent")
            r = client.post(httpx.URL(url).path, json=k["json"], headers=k.get("headers"))
            seen["agent_trace"] = r.headers.get("X-Trace-Id")
            return r

    monkeypatch.setattr("common.a2a.httpx.Client", _C)
    with tracing.span("test.root"):
        tid = tracing.current_trace_id()
        call_agent("http://pr-gate", "decide_pr", {"findings": []})
    assert seen["traceparent"] and tid in seen["traceparent"]
    assert seen["agent_trace"] == tid  # the agent continued the caller's trace
    assert any(s.name == "agent.decide_pr" and format(s.context.trace_id, "032x") == tid
               for s in spans.get_finished_spans())


def test_every_response_has_trace_header():
    r = TestClient(app).get("/scans/scan-000000000000")
    assert r.status_code == 404 and len(r.headers.get("X-Trace-Id", "")) == 32


def test_human_review_pause_is_not_an_error(spans):
    run_scan("scan-trace-pr", str(TEST_REPO), mode="pr", files=["app/db/users.py"])
    review = [s for s in spans.get_finished_spans() if s.name == "workflow.node.human_review"]
    assert review and all(s.status.status_code.name != "ERROR" for s in review)
    assert any(e.name == "interrupted" for e in review[0].events)


def test_clone_failure_of_github_url_is_repo_error():
    from common.metrics import classify_error
    assert classify_error("prepare_repo: Command '['git', 'clone', 'https://github.com/x/y']' failed") == "REPO_ERROR"

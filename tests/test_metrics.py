"""Observability: Prometheus metrics (§7.3) are recorded by the workflow and API, carry only
bounded labels, and are never served on the public API port."""
import json

from fastapi.testclient import TestClient
from prometheus_client import REGISTRY, generate_latest

from common import metrics
from orchestrator.graph import run_scan
from orchestrator.main import app
from tests.conftest import TEST_REPO

PR = {"owner": "acme", "repo": "shop", "number": 7, "head_sha": "abc123"}


def _v(name: str, **labels) -> float:
    return REGISTRY.get_sample_value(name, labels) or 0.0


def test_full_scan_records_scan_step_and_finding_metrics():
    before_ok = _v("cg_scans_total", mode="full", status="ok")
    before_crit = sum(_v("cg_findings_total", severity="critical", category=c)
                      for c in ("vulnerability", "bug", "code_smell", "error"))
    before_steps = _v("cg_step_duration_ms_count", agent="scanner", step="scan")
    before_dur = _v("cg_scan_duration_ms_count", mode="full")
    before_tools = _v("cg_tool_calls_total", tool="codeguardian-rules", status="ok")
    before_report = _v("cg_report_validation_total", result="approved")

    run_scan("scan-metrics1", str(TEST_REPO))

    assert _v("cg_scans_total", mode="full", status="ok") == before_ok + 1
    assert _v("cg_scan_duration_ms_count", mode="full") == before_dur + 1
    assert _v("cg_step_duration_ms_count", agent="scanner", step="scan") > before_steps
    assert _v("cg_tool_calls_total", tool="codeguardian-rules", status="ok") > before_tools
    assert _v("cg_report_validation_total", result="approved") == before_report + 1
    after_crit = sum(_v("cg_findings_total", severity="critical", category=c)
                     for c in ("vulnerability", "bug", "code_smell", "error"))
    assert after_crit > before_crit
    assert _v("cg_scans_in_progress", mode="full") == 0


def test_blocked_pr_and_fail_closed_are_counted():
    block0 = _v("cg_pr_decisions_total", decision="block")
    ttd0 = _v("cg_pr_time_to_decision_ms_count")
    run_scan("scan-metrics-pr", str(TEST_REPO), mode="pr", files=["app/db/users.py"], pr=PR)
    assert _v("cg_pr_decisions_total", decision="block") == block0 + 1
    assert _v("cg_pr_time_to_decision_ms_count") == ttd0 + 1

    fc0 = _v("cg_pr_decisions_total", decision="fail_closed")
    err0 = _v("cg_errors_total", code="VALIDATION_FAILED")
    rebuild0 = _v("cg_retries_total", component="report", error_code="VALIDATION_FAILED")
    run_scan("scan-metrics-bad", str(TEST_REPO), mode="pr", files=["app/db/users.py"], pr=PR,
             test_corrupt_report=True)
    assert _v("cg_pr_decisions_total", decision="fail_closed") == fc0 + 1
    assert _v("cg_errors_total", code="VALIDATION_FAILED") == err0 + 1
    assert _v("cg_retries_total", component="report", error_code="VALIDATION_FAILED") > rebuild0


def test_scan_failure_is_classified():
    failed0 = _v("cg_scans_total", mode="full", status="failed")
    repo0 = _v("cg_errors_total", code="REPO_ERROR")
    run_scan("scan-metrics-missing", "does/not/exist")
    assert _v("cg_scans_total", mode="full", status="failed") == failed0 + 1
    assert _v("cg_errors_total", code="REPO_ERROR") == repo0 + 1


def test_webhook_and_http_metrics_use_bounded_labels():
    c = TestClient(app)
    bad0 = _v("cg_webhook_events_total", event="pull_request", outcome="bad_signature")
    body = json.dumps({"action": "opened"}).encode()
    for _ in range(3):
        r = c.post("/webhooks/github", content=body,
                   headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": "sha256=wrong"})
        assert r.status_code == 401
    assert _v("cg_webhook_events_total", event="pull_request", outcome="bad_signature") == bad0 + 3
    # an unknown event name must not become a new label value
    c.post("/webhooks/github", content=body, headers={"X-GitHub-Event": "evil-" + "x" * 50})
    assert _v("cg_webhook_events_total", event="other", outcome="bad_signature") >= 1

    c.get("/scans/scan-0123456789ab")  # 404, path contains an id
    text = generate_latest(REGISTRY).decode()
    assert 'route="/scans/{scan_id}"' in text
    assert "scan-0123456789ab" not in text and "scan-metrics" not in text  # no ids in labels
    assert "evil-" not in text
    assert _v("cg_http_requests_total", method="POST", route="/webhooks/github", status="4xx") >= 3


def test_metrics_not_served_on_public_port():
    c = TestClient(app)
    assert c.get("/metrics").status_code in (401, 404, 405)


def test_error_taxonomy():
    assert metrics.classify_error("time budget exceeded before validation") == "SCAN_TIMEOUT"
    assert metrics.classify_error("report validation failed after 3 attempt(s)") == "VALIDATION_FAILED"
    assert metrics.classify_error("prepare_repo: repository not found: x") == "REPO_ERROR"
    assert metrics.classify_error("scan: A2AError: connection refused") == "A2A_UNREACHABLE"

    class RateLimitError(Exception):
        pass

    class NotFoundError(Exception):
        pass

    assert metrics.llm_error_code(RateLimitError("429 Too Many Requests")) == "429"
    assert metrics.llm_error_code(NotFoundError("DeploymentNotFound")) == "not_found"
    assert metrics.llm_error_code(TimeoutError("timed out")) == "timeout"


def test_llm_callback_counts_tokens_and_errors():
    import uuid

    from langchain_core.messages import AIMessage
    from langchain_core.outputs import ChatGeneration, LLMResult

    cb = metrics.llm_callback("gpt-test")
    tok0 = _v("cg_llm_tokens_total", deployment="gpt-test", kind="prompt", agent="validator")
    token = metrics.current_agent.set("validator")
    try:
        rid = uuid.uuid4()
        cb.on_chat_model_start({}, [[]], run_id=rid)
        msg = AIMessage(content="ok", usage_metadata={"input_tokens": 120, "output_tokens": 30, "total_tokens": 150})
        cb.on_llm_end(LLMResult(generations=[[ChatGeneration(message=msg)]]), run_id=rid)
        rid2 = uuid.uuid4()
        cb.on_chat_model_start({}, [[]], run_id=rid2)
        err0 = _v("cg_llm_errors_total", code="429")
        cb.on_llm_error(type("RateLimitError", (Exception,), {})("429"), run_id=rid2)
    finally:
        metrics.current_agent.reset(token)
    assert _v("cg_llm_tokens_total", deployment="gpt-test", kind="prompt", agent="validator") == tok0 + 120
    assert _v("cg_llm_tokens_total", deployment="gpt-test", kind="completion", agent="validator") >= 30
    assert _v("cg_llm_errors_total", code="429") == err0 + 1
    assert _v("cg_llm_calls_total", deployment="gpt-test", agent="validator", status="ok") >= 1


def test_monitoring_assets_are_consistent():
    """Every metric used by the dashboards and alert rules is one the code defines."""
    import re
    from pathlib import Path

    import yaml

    root = Path(__file__).resolve().parent.parent / "monitoring"
    defined = {m.name for m in REGISTRY.collect()}  # e.g. cg_scans (counter), cg_scan_duration_ms
    exprs = [r["expr"] for g in yaml.safe_load((root / "alerts/codeguardian.yml").read_text())["groups"]
             for r in g["rules"]]
    for f in (root / "grafana/dashboards").glob("*.json"):
        for p in json.loads(f.read_text(encoding="utf-8"))["panels"]:
            exprs += [t["expr"] for t in p.get("targets", []) if "expr" in t]  # skip Elasticsearch (logs) targets
    used = set()
    for e in exprs:
        used |= set(re.findall(r"\b(cg_[a-z_]+)", e))
    assert used, "no cg_ metrics found in monitoring assets"
    for name in used:
        base = re.sub(r"_(total|bucket|count|sum)$", "", name)
        assert base in defined, f"{name} is used in monitoring/ but not defined in common/metrics.py"
    dashboards = sorted(p.name for p in (root / "grafana/dashboards").glob("*.json"))
    assert len(dashboards) == 5

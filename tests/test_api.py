"""Integration: API, signed webhook accepted / unsigned rejected, A2A protocol round trip."""
import hashlib
import hmac
import json

from fastapi.testclient import TestClient

from orchestrator.main import app
from tests.conftest import TEST_REPO


def _sig(body: bytes, secret="test-secret"):
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def test_scan_api_and_reports():
    c = TestClient(app)
    r = c.post("/scans?wait=true", json={"repo": str(TEST_REPO)})
    assert r.status_code == 200 and r.json()["status"] == "completed"
    sid = r.json()["scan_id"]
    assert c.get(f"/scans/{sid}").json()["total_findings"] >= 20
    assert "CodeGuardian AI" in c.get(f"/scans/{sid}/report.html").text
    assert c.get(f"/scans/{sid}/report.pdf").content[:4] == b"%PDF"
    assert c.get(f"/scans/{sid}/report.exe").status_code == 400
    assert c.get("/scans/..%2F..%2Fetc/report.json").status_code in (400, 404)


def test_api_key_enforced(monkeypatch):
    from common.config import get_settings
    monkeypatch.setenv("API_KEY", "k1")
    get_settings.cache_clear()
    c = TestClient(app)
    assert c.get("/scans").status_code == 401
    assert c.get("/scans", headers={"X-API-Key": "k1"}).status_code == 200


def test_webhook_signature():
    c = TestClient(app)
    body = json.dumps({"action": "closed"}).encode()
    assert c.post("/webhooks/github", content=body, headers={"X-GitHub-Event": "pull_request"}).status_code == 401
    assert c.post("/webhooks/github", content=body, headers={"X-GitHub-Event": "pull_request",
                  "X-Hub-Signature-256": _sig(body, "wrong")}).status_code == 401
    r = c.post("/webhooks/github", content=body, headers={"X-GitHub-Event": "pull_request",
               "X-Hub-Signature-256": _sig(body), "Content-Type": "application/json"})
    assert r.status_code == 200 and r.json()["status"] == "ignored"


def test_webhook_dedupes_delivery(monkeypatch):
    import orchestrator.main as m
    monkeypatch.setattr(m, "_pr_scan", lambda *a, **k: None)
    c = TestClient(app)
    body = json.dumps({"action": "opened", "pull_request": {}, "repository": {}}).encode()
    h = {"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": _sig(body), "X-GitHub-Delivery": "d-1",
         "Content-Type": "application/json"}
    assert c.post("/webhooks/github", content=body, headers=h).json()["status"] == "accepted"
    assert c.post("/webhooks/github", content=body, headers=h).json()["status"] == "duplicate"


def test_feedback_validation():
    c = TestClient(app)
    assert c.post("/feedback", json={"repo": "r", "fingerprint": "f", "decision": "bogus", "user": "u"}).status_code == 400
    assert c.post("/feedback", json={"repo": "r", "fingerprint": "f", "decision": "fixed", "user": "u"}).status_code == 200


def test_override_requires_awaiting_review():
    c = TestClient(app)
    assert c.post("/scans/scan-nope/override", json={"user": "u", "reason": "r"}).status_code == 409


def test_a2a_agent_card_and_task(monkeypatch):
    from common.a2a import call_agent
    from services.pr_gate.main import app as gate_app
    import httpx

    client = TestClient(gate_app)
    card = client.get("/.well-known/agent.json").json()
    assert {s["id"] for s in card["skills"]} == {"decide_pr", "publish_result"}

    class _C:  # route httpx.Client through the in-process TestClient
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def get(self, url, **k): return client.get(httpx.URL(url).path)
        def post(self, url, **k): return client.post(httpx.URL(url).path, json=k["json"], headers=k.get("headers"))

    monkeypatch.setattr("common.a2a.httpx.Client", _C)
    out = call_agent("http://pr-gate", "decide_pr", {"findings": []})
    assert out["decision"] == "APPROVE"


def test_a2a_rejects_bad_token(monkeypatch):
    from common.config import get_settings
    from services.validator.main import app as vapp
    monkeypatch.setenv("A2A_TOKEN", "secret-token")
    get_settings.cache_clear()
    r = TestClient(vapp).post("/a2a", json={"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {}})
    assert r.status_code == 401


def test_ui_served_with_security_headers():
    c = TestClient(app)
    r = c.get("/")
    assert r.status_code == 200 and "CodeGuardian AI" in r.text
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert r.headers["x-frame-options"] == "DENY"
    assert c.get("/ui/app.js").status_code == 200
    assert c.get("/ui/app.css").status_code == 200
    assert c.get("/ui/../common/config.py").status_code == 404


def test_report_html_is_sandboxed_and_findings_carry_fingerprint():
    c = TestClient(app)
    sid = c.post("/scans?wait=true", json={"repo": str(TEST_REPO)}).json()["scan_id"]
    assert c.get(f"/scans/{sid}/report.html").headers["content-security-policy"].startswith("sandbox")
    findings = c.get(f"/scans/{sid}/report.json").json()["findings"]
    assert findings and all(len(f["fingerprint"]) == 16 for f in findings)


def test_async_scan_is_visible_immediately(monkeypatch):
    import orchestrator.main as m
    monkeypatch.setattr(m, "_safe_run", lambda **kw: None)  # keep the background task from running
    c = TestClient(app)
    sid = c.post("/scans", json={"repo": str(TEST_REPO)}).json()["scan_id"]
    assert c.get(f"/scans/{sid}").json()["status"] == "queued"

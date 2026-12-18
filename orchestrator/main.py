"""Orchestrator API: scans, reports, feedback, reviewer override and the GitHub PR webhook."""
from __future__ import annotations

import hashlib
import hmac
import uuid
from pathlib import Path

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from common import metrics, tracing
from common.config import get_settings
from common.logging_utils import get_logger
from common.models import ScanRequest
from memory.store import FEEDBACK_DECISIONS, get_store
from mcp_servers.github_mcp import tools as gh
from mcp_servers.report_mcp import tools as report_tools
from orchestrator.graph import resume_review, run_scan

log = get_logger("orchestrator-api")
app = FastAPI(title="CodeGuardian AI Orchestrator", version="1.0.0")
metrics.instrument_app(app)
metrics.start_metrics_server(get_settings().metrics_port)
tracing.instrument_app(app, "orchestrator")
PR_ACTIONS = {"opened", "synchronize", "reopened"}
STATIC = Path(__file__).parent / "static"
UI_CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
          "connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
          "frame-ancestors 'none'")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    path = request.url.path
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    if path == "/" or path.startswith("/ui/"):
        resp.headers["Content-Security-Policy"] = UI_CSP
        resp.headers["X-Frame-Options"] = "DENY"
    elif path.endswith("/report.html"):
        # report content comes from scanned (untrusted) code: never let it run scripts
        resp.headers["Content-Security-Policy"] = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:"
    return resp


app.mount("/ui", StaticFiles(directory=STATIC), name="ui")


@app.get("/", include_in_schema=False)
def ui_index():
    return FileResponse(STATIC / "index.html", media_type="text/html")


def require_api_key(x_api_key: str = Header(default="")):
    key = get_settings().api_key
    if key and not hmac.compare_digest(x_api_key, key):
        raise HTTPException(401, "invalid API key")


def _new_id() -> str:
    return f"scan-{uuid.uuid4().hex[:12]}"


def _safe_run(**kw):
    try:
        run_scan(**kw)
    except Exception as e:  # already recorded as failed (fail closed)
        log.error(f"scan {kw.get('scan_id')} failed: {e}")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/scans", dependencies=[Depends(require_api_key)])
def create_scan(req: ScanRequest, background: BackgroundTasks, wait: bool = False):
    scan_id = _new_id()
    kw = dict(scan_id=scan_id, repo=req.repo, ref=req.ref, mode=req.mode, files=req.files, pr=req.pr)
    if wait:
        _safe_run(**kw)
        return get_store().get_run(scan_id)
    # record the scan before responding so GET /scans/{id} never 404s for an accepted scan
    get_store().save_run({"scan_id": scan_id, "repo": req.repo, "mode": req.mode, "status": "queued"})
    background.add_task(_safe_run, **kw)
    return {"scan_id": scan_id, "status": "accepted", "status_url": f"/scans/{scan_id}"}


@app.get("/scans", dependencies=[Depends(require_api_key)])
def list_scans():
    return get_store().list_runs()


@app.get("/scans/{scan_id}", dependencies=[Depends(require_api_key)])
def get_scan(scan_id: str):
    run = get_store().get_run(scan_id)
    if not run:
        raise HTTPException(404, "scan not found")
    return run


@app.get("/scans/{scan_id}/report.{fmt}", dependencies=[Depends(require_api_key)])
def get_report(scan_id: str, fmt: str):
    if fmt not in ("html", "json", "pdf"):
        raise HTTPException(400, "format must be html, json or pdf")
    try:
        path = report_tools._dir(scan_id) / f"report.{fmt}"
    except ValueError:
        raise HTTPException(400, "invalid scan id") from None
    if not path.exists():
        raise HTTPException(404, "report not found")
    if fmt == "html":
        return HTMLResponse(path.read_text(encoding="utf-8"))
    return FileResponse(path, media_type="application/pdf" if fmt == "pdf" else "application/json")


class FeedbackIn(BaseModel):
    repo: str
    fingerprint: str
    decision: str  # false_positive | accepted_risk | fixed
    user: str
    reason: str = ""


@app.post("/feedback", dependencies=[Depends(require_api_key)])
def feedback(fb: FeedbackIn):
    if fb.decision not in FEEDBACK_DECISIONS:
        raise HTTPException(400, f"decision must be one of {sorted(FEEDBACK_DECISIONS)}")
    metrics.FEEDBACK.labels(fb.decision).inc()
    return get_store().add_feedback(fb.repo, fb.fingerprint, fb.decision, fb.user, fb.reason)


class OverrideIn(BaseModel):
    user: str
    reason: str
    approve: bool = True


@app.post("/scans/{scan_id}/override", dependencies=[Depends(require_api_key)])
def override(scan_id: str, body: OverrideIn):
    run = get_store().get_run(scan_id)
    if not run or run.get("status") != "awaiting_review":
        raise HTTPException(409, "scan is not awaiting human review")
    if body.approve and not body.reason.strip():
        raise HTTPException(400, "a reason is mandatory for an override")
    result = resume_review(scan_id, body.user, body.reason, body.approve)
    return {"scan_id": scan_id, "decision": (result.get("decision") or {}).get("decision"),
            "overridden": (result.get("decision") or {}).get("overridden", False)}


def verify_signature(body: bytes, signature: str, secret: str) -> bool:
    if not secret:
        return False  # fail closed: webhook secret must be configured
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature or "", expected)


def _pr_scan(scan_id: str, payload: dict):
    pr, repo = payload["pull_request"], payload["repository"]
    owner, name = repo["owner"]["login"], repo["name"]
    info = {"owner": owner, "repo": name, "number": pr["number"], "head_sha": pr["head"]["sha"]}
    try:
        info["check_run_id"] = gh.create_check_run(owner, name, pr["head"]["sha"]).get("id")
        files = [f["filename"] for f in gh.get_pr_files(owner, name, pr["number"]) if f["status"] != "removed"]
    except Exception as e:
        log.error(f"cannot fetch PR data: {e}")
        metrics.ERRORS.labels("GITHUB_API_ERROR").inc()
        metrics.PR_DECISIONS.labels("fail_closed").inc()
        get_store().save_run({"scan_id": scan_id, "status": "failed", "errors": [str(e)], "decision": "BLOCK"})
        if info.get("check_run_id"):
            gh.update_check_run(owner, name, info["check_run_id"], "failure", "CodeGuardian AI: BLOCK",
                                f"Fail closed: could not fetch PR data ({e}). Re-run required.")
        return
    _safe_run(scan_id=scan_id, repo=pr["head"]["repo"]["clone_url"], ref=pr["head"]["sha"], mode="pr",
              files=files, pr=info)


@app.post("/webhooks/github")
async def github_webhook(request: Request, background: BackgroundTasks):
    body = await request.body()
    event = request.headers.get("X-GitHub-Event")
    ev = metrics.webhook_event_label(event)
    if not verify_signature(body, request.headers.get("X-Hub-Signature-256", ""), get_settings().github_webhook_secret):
        metrics.WEBHOOK_EVENTS.labels(ev, "bad_signature").inc()
        metrics.ERRORS.labels("WEBHOOK_BAD_SIGNATURE").inc()
        log.warning("webhook rejected: bad signature")
        raise HTTPException(401, "bad signature")
    delivery = request.headers.get("X-GitHub-Delivery", "")
    payload = await request.json()
    if event != "pull_request" or payload.get("action") not in PR_ACTIONS:
        metrics.WEBHOOK_EVENTS.labels(ev, "ignored").inc()
        return {"status": "ignored"}
    if delivery and get_store().seen_delivery(delivery):
        metrics.WEBHOOK_EVENTS.labels(ev, "duplicate").inc()
        return {"status": "duplicate"}
    metrics.WEBHOOK_EVENTS.labels(ev, "accepted").inc()
    scan_id = _new_id()
    get_store().save_run({"scan_id": scan_id, "repo": (payload.get("repository") or {}).get("full_name"),
                          "mode": "pr", "status": "queued"})
    background.add_task(_pr_scan, scan_id, payload)
    return {"status": "accepted", "scan_id": scan_id}

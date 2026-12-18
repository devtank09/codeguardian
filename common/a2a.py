"""Minimal A2A (Agent-to-Agent) protocol implementation.

Each agent service publishes an agent card at ``/.well-known/agent.json`` and accepts JSON-RPC 2.0
``message/send`` requests at ``POST /a2a``. The message carries one ``data`` part with
``{"skill": <name>, "input": {...}}``; the response is a completed Task whose artifact holds the
skill output. Calls are authenticated with a bearer token and carry ``X-Correlation-Id``.
"""
from __future__ import annotations

import uuid
from typing import Any, Callable

import httpx
from fastapi import FastAPI, Header, HTTPException, Request

from common.config import get_settings
from common import metrics, tracing
from common.logging_utils import correlation_id, get_logger

log = get_logger("a2a")


def build_agent_app(name: str, description: str, skills: dict[str, Callable[[dict], Any]]) -> FastAPI:
    app = FastAPI(title=name)
    metrics.instrument_app(app)
    metrics.start_metrics_server(get_settings().metrics_port)
    tracing.instrument_app(app, name)
    agent_label = name.removesuffix("-agent").replace("-", "_")

    @app.get("/health")
    def health():
        return {"status": "ok", "agent": name}

    @app.get("/.well-known/agent.json")
    def agent_card(request: Request):
        return {
            "name": name,
            "description": description,
            "url": str(request.base_url).rstrip("/") + "/a2a",
            "version": "1.0.0",
            "protocolVersion": "0.2",
            "capabilities": {"streaming": False},
            "defaultInputModes": ["application/json"],
            "defaultOutputModes": ["application/json"],
            "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
            "skills": [{"id": s, "name": s, "description": (fn.__doc__ or s).strip()} for s, fn in skills.items()],
        }

    @app.post("/a2a")
    async def rpc(request: Request, authorization: str = Header(default=""),
                  x_correlation_id: str = Header(default="-")):
        token = get_settings().a2a_token
        if token and authorization != f"Bearer {token}":
            raise HTTPException(401, "invalid A2A token")
        correlation_id.set(x_correlation_id)
        metrics.current_agent.set(agent_label)
        body = await request.json()
        rid = body.get("id")
        if body.get("method") != "message/send":
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}}
        parts = body.get("params", {}).get("message", {}).get("parts", [])
        data = next((p.get("data") for p in parts if p.get("kind") == "data"), None) or {}
        skill = data.get("skill")
        if skill not in skills:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": f"unknown skill {skill}"}}
        tracing.trace.get_current_span().set_attribute("cg.skill", skill)
        log.info(f"{name}: skill {skill} invoked")
        task_id = str(uuid.uuid4())
        try:
            with tracing.span(f"agent.{skill}", **{"cg.agent": name, "cg.scan_id": x_correlation_id}):
                out = skills[skill](data.get("input", {}))
            return {"jsonrpc": "2.0", "id": rid, "result": {
                "kind": "task", "id": task_id, "contextId": x_correlation_id,
                "status": {"state": "completed"},
                "artifacts": [{"artifactId": str(uuid.uuid4()), "parts": [{"kind": "data", "data": out}]}],
            }}
        except Exception as e:
            tracing.mark_error(tracing.trace.get_current_span(), f"{skill} failed: {type(e).__name__}", "AGENT_SKILL_FAILED")
            log.exception(f"{name}: skill {skill} failed")
            return {"jsonrpc": "2.0", "id": rid, "result": {
                "kind": "task", "id": task_id, "contextId": x_correlation_id,
                "status": {"state": "failed", "message": str(e)}, "artifacts": []}}

    return app


class A2AError(RuntimeError):
    pass


def call_agent(base_url: str, skill: str, payload: dict, timeout: float = 300.0, retries: int = 1) -> Any:
    """Discover the agent card, send a task, return the artifact data. Retries once then raises."""
    headers = {"X-Correlation-Id": correlation_id.get()}
    tracing.propagate.inject(headers)  # W3C traceparent: the agent continues this trace
    token = get_settings().a2a_token
    if token:
        headers["Authorization"] = f"Bearer {token}"
    last: Exception | None = None
    for attempt in range(retries + 1):
        try:
            with httpx.Client(timeout=timeout) as c:
                card = c.get(base_url.rstrip("/") + "/.well-known/agent.json").json()
                if skill not in {s["id"] for s in card.get("skills", [])}:
                    raise A2AError(f"agent {card.get('name')} has no skill {skill}")
                msg = {"jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": "message/send", "params": {
                    "message": {"role": "user", "messageId": str(uuid.uuid4()),
                                "parts": [{"kind": "data", "data": {"skill": skill, "input": payload}}]}}}
                r = c.post(card["url"], json=msg, headers=headers)
                r.raise_for_status()
                body = r.json()
            if "error" in body:
                raise A2AError(body["error"]["message"])
            task = body["result"]
            if task["status"]["state"] != "completed":
                raise A2AError(f"task failed: {task['status'].get('message')}")
            return task["artifacts"][0]["parts"][0]["data"]
        except Exception as e:
            last = e
            if attempt < retries:
                metrics.RETRIES.labels("a2a", "A2A_UNREACHABLE").inc()
            log.warning(f"A2A call {skill} to {base_url} failed (attempt {attempt + 1}): {e}")
    raise A2AError(f"A2A call {skill} to {base_url} failed: {last}")

"""LangGraph orchestration (§4.8 / Phase 8): the governed agent chain with fan-out, retries,
fail-closed routing, human-in-the-loop override and checkpointing."""
from __future__ import annotations

import base64
import operator
import re
import sqlite3
import subprocess
import time
from collections import defaultdict
from pathlib import PurePosixPath
from typing import Annotated, Any, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, Send, interrupt

from common import metrics, tracing
from common.config import get_settings
from common.logging_utils import correlation_id, get_logger
from common.models import Finding, fingerprint
from memory.store import get_store
from mcp_servers.repo_mcp import tools as repo_tools
from mcp_servers.report_mcp import tools as report_tools
from orchestrator.workflow import invoke
from rag.ingest import load_chunks

log = get_logger("orchestrator")
FILES_PER_GROUP = 25


class ScanState(TypedDict, total=False):
    scan_id: str
    repo: str  # source (path or URL)
    repo_id: str  # sandbox id
    repo_key: str  # memory partition key
    ref: str
    mode: str  # full | pr
    pr: dict
    requested_files: list
    file_inventory: dict
    candidate_findings: Annotated[list, operator.add]  # reducer merges parallel scan results
    validated_findings: list
    suppressed_findings: list
    fixed_findings: list
    report_draft: dict
    report_status: str
    report_defects: list
    text_overrides: dict
    retry_count: int
    decision: dict
    override: dict
    errors: Annotated[list, operator.add]
    report_paths: dict
    deadline: float
    started_at: float
    trace_carrier: dict  # W3C trace context of the scan.run span (parent of every node span)
    trace_id: str
    commit: str
    test_corrupt_report: bool  # test hook: always corrupt the draft


def _budget_exceeded(s: ScanState) -> bool:
    return time.time() > s.get("deadline", float("inf"))


def _src(s: dict) -> dict:
    """Clone source for agents running in other containers (lazy clone via repo_tools.ensure_repo)."""
    return {"source": s.get("source") or s.get("repo"), "ref": s.get("ref", "HEAD")}


# ------------------------------------------------------------------ nodes
def prepare_repo(s: ScanState) -> dict:
    correlation_id.set(s["scan_id"])
    try:
        repo_id = repo_tools.clone_repo(s["repo"], s.get("ref", "HEAD"), repo_id=s["scan_id"])
        inv = repo_tools.inventory(repo_id)
        if s.get("requested_files") is not None:  # PR mode: changed files + neighbours
            changed = [f for f in s["requested_files"] if f in inv["files"]]
            neighbours = set()
            for f in changed:
                mod = PurePosixPath(f).stem
                if mod != "__init__":
                    for hit in repo_tools.search_code(repo_id, rf"^\s*(from\s+\S*\b{re.escape(mod)}\b\s+import|import\s+\S*\b{re.escape(mod)}\b)"):
                        neighbours.add(hit["file"])
            inv["files"] = sorted(set(changed) | neighbours)
            inv["dependency_files"] = [d for d in inv["dependency_files"] if d in s["requested_files"]]
        commit = None
        try:
            commit = subprocess.run(["git", "-C", str(repo_tools.repo_path(repo_id)), "rev-parse", "HEAD"],
                                    capture_output=True, text=True, timeout=10).stdout.strip() or None
        except Exception:
            pass
        log.info(f"prepared {repo_id}: {len(inv['files'])} files")
        return {"repo_id": repo_id, "file_inventory": inv, "commit": commit}
    except Exception as e:
        log.exception("prepare_repo failed")
        return {"errors": [f"prepare_repo: {e}"]}


def fan_out(s: ScanState):
    if s.get("errors"):
        return "fail"
    inv = s["file_inventory"]
    groups: dict[str, list] = defaultdict(list)
    for f in inv["files"]:
        groups[str(PurePosixPath(f).parent)].append(f)
    batches = []
    for _, files in sorted(groups.items()):
        for i in range(0, len(files), FILES_PER_GROUP):
            batches.append(files[i:i + FILES_PER_GROUP])
    if not batches:
        batches = [[]]
    remaining = max(1, int(s["deadline"] - time.time()))
    return [Send("scan", {"scan_id": s["scan_id"], "repo_id": s["repo_id"], "files": b, **_src(s),
                          "trace_carrier": s.get("trace_carrier"),
                          "dependency_files": inv["dependency_files"] if i == 0 else [], "time_budget": remaining})
            for i, b in enumerate(batches)]


def scan(task: dict) -> dict:
    correlation_id.set(task["scan_id"])
    try:
        out = invoke("scanner", "scan_files", {"repo": task["repo_id"], "files": task["files"], **_src(task),
                                               "dependency_files": task["dependency_files"],
                                               "time_budget": task["time_budget"]})
        return {"candidate_findings": out}
    except Exception as e:
        log.exception("scan failed")
        return {"errors": [f"scan: {e}"]}


def validate_findings(s: ScanState) -> dict:
    if s.get("errors"):
        return {}
    if _budget_exceeded(s):
        return {"errors": ["time budget exceeded before validation"]}
    try:
        # merge duplicates that came from different file groups
        from agents.scanner.agent import merge_findings

        merged = merge_findings([Finding(**f) for f in s.get("candidate_findings", [])])
        res = invoke("validator", "validate_findings", {
            "repo": s["repo_id"], **_src(s), "repo_key": s["repo_key"], "candidates": [f.model_dump(mode="json") for f in merged]})
        return {"validated_findings": res["validated"], "suppressed_findings": res["suppressed"],
                "fixed_findings": res["fixed"]}
    except Exception as e:
        log.exception("validation failed")
        return {"errors": [f"validate_findings: {e}"]}


def _meta(s: ScanState) -> dict:
    st = get_settings()
    inv = s.get("file_inventory", {})
    tools = ["codeguardian-rules (AST)", "dependency-audit"]
    from mcp_servers.analysis_mcp.tools import _tool

    tools += [t for t in ("bandit", "semgrep", "ruff", "gitleaks") if _tool(t)]
    if st.llm_enabled:
        tools.append("Azure OpenAI LLM review")
    return {"scan_id": s["scan_id"], "repo": s["repo"], "repo_display": s.get("repo_key"), "ref": s.get("ref"),
            "commit": s.get("commit"), "mode": s.get("mode"), "files": inv.get("files", []),
            "skipped": inv.get("skipped", []), "tools": tools,
            "model": st.azure_openai_chat_deployment if st.llm_enabled else "none (deterministic mode)",
            "knowledge_sources": sorted({c["source"].split(" — ")[0] for c in load_chunks()}),
            "limits": {"max_files": st.max_files, "max_file_bytes": st.max_file_bytes,
                       "llm_max_files": st.llm_max_files, "time_budget_s": st.scan_time_budget_seconds}}


def build_report(s: ScanState) -> dict:
    if s.get("errors"):
        return {}
    try:
        draft = invoke("report", "build_report", {
            "meta": _meta(s), "validated": s.get("validated_findings", []),
            "suppressed": s.get("suppressed_findings", []), "fixed": s.get("fixed_findings", []),
            "defects": s.get("report_defects", []), "attempt": s.get("retry_count", 0),
            "text_overrides": s.get("text_overrides", {})})
        overrides = draft.pop("text_overrides", {}) or {}
        if s.get("test_corrupt_report"):
            draft["executive_summary"]["total_findings"] = -1
            draft["findings"].append({**(draft["findings"][0] if draft["findings"] else {}), "id": "CG-9999",
                                      "file_path": "does/not/exist.py", "start_line": 1, "end_line": 1,
                                      "title": "fake", "evidence": "x", "severity": "info", "category": "bug",
                                      "explanation": "x", "suggested_fix": "x"})
        return {"report_draft": draft, "text_overrides": overrides}
    except Exception as e:
        log.exception("build_report failed")
        return {"errors": [f"build_report: {e}"]}


def validate_report(s: ScanState) -> dict:
    if s.get("errors"):
        return {"report_status": "error"}
    try:
        res = invoke("report_validator", "validate_report", {"repo": s["repo_id"], **_src(s), "report": s["report_draft"]})
    except Exception as e:
        return {"errors": [f"validate_report: {e}"], "report_status": "error"}
    draft = {**s["report_draft"], "validation_record": {**res, "defects": s.get("report_defects", []) + res["defects"]}}
    if res["approved"]:
        metrics.REPORT_VALIDATION.labels("approved").inc()
        return {"report_status": "approved", "report_draft": draft}
    metrics.REPORT_VALIDATION.labels("defects").inc()
    log.warning(f"report defects: {res['defects'][:5]}")
    return {"report_status": "defects", "report_defects": res["defects"], "report_draft": draft,
            "retry_count": s.get("retry_count", 0) + 1}


def route_after_report_check(s: ScanState) -> str:
    if s.get("report_status") == "approved":
        return "decide_pr" if s.get("mode") == "pr" else "publish"
    if s.get("report_status") == "defects" and s.get("retry_count", 0) <= get_settings().report_max_retries \
            and not _budget_exceeded(s):
        metrics.RETRIES.labels("report", "VALIDATION_FAILED").inc()
        return "build_report"
    return "fail"


def decide_pr(s: ScanState) -> dict:
    gate = invoke("pr_gate", "decide_pr", {"findings": s.get("validated_findings", []), "override": s.get("override")})
    _record_decision(s, gate)
    draft = {**s["report_draft"]}
    draft["executive_summary"] = {**draft["executive_summary"], "gate_result": gate}
    return {"decision": gate, "report_draft": draft}


def publish(s: ScanState) -> dict:
    scan_id = s["scan_id"]
    report = s["report_draft"]
    rendered = invoke("report", "render_report", {"report": report})
    paths = report_tools.save_report(scan_id, {"report.json": rendered["json"], "report.html": rendered["html"],
                                               "report.pdf": base64.b64decode(rendered["pdf_b64"])})
    store = get_store()
    # long-term memory: findings history (fingerprint -> summary)
    history = store.get_history(s["repo_key"])
    current = set()
    for f in s.get("validated_findings", []):
        fp = fingerprint(f.get("rule_id") or f["title"], f["file_path"], f["evidence"])
        current.add(fp)
        history[fp] = {"title": f["title"], "file_path": f["file_path"], "rule_id": f.get("rule_id"),
                       "severity": f["severity"], "status": "open", "last_seen": scan_id,
                       "first_seen": history.get(fp, {}).get("first_seen", scan_id)}
    for fp, h in history.items():
        if fp not in current and h.get("status") == "open" and not any(
                fp == fingerprint(x.get("rule_id") or x["title"], x["file_path"], x["evidence"])
                for x in s.get("suppressed_findings", [])):
            if s.get("mode") == "full":
                h["status"] = "fixed"
    store.save_history(s["repo_key"], history)
    for f in s.get("validated_findings", []):
        metrics.FINDINGS.labels(f.get("severity", "info"), f.get("category", "bug")).inc()
        metrics.FINDING_CHANGES.labels("existing" if f.get("status") == "existing" else "new").inc()
    metrics.FINDING_CHANGES.labels("fixed").inc(len(s.get("fixed_findings") or []))
    es = report["executive_summary"]
    run = {"scan_id": scan_id, "repo": s["repo_key"], "mode": s.get("mode"), "status": "completed",
           "report_status": s.get("report_status"), "counts": es["counts_by_severity"],
           "total_findings": es["total_findings"], "report_paths": paths,
           "decision": (s.get("decision") or {}).get("decision"), "trace_id": s.get("trace_id")}
    if s.get("mode") == "pr" and s.get("pr"):
        from agents.report.agent import report_url

        invoke("pr_gate", "publish_result", {"pr": s["pr"], "gate": s["decision"],
                                             "findings": s.get("validated_findings", []), "report_url": report_url(scan_id)})
    # must match route_after_publish: the graph pauses for a reviewer whenever this is true
    if route_after_publish(s) == "human_review":
        run["status"] = "awaiting_review"
    store.save_run(run)
    return {"report_paths": paths}


def route_after_publish(s: ScanState) -> str:
    d = s.get("decision") or {}
    if s.get("mode") == "pr" and d.get("decision") == "BLOCK" and not d.get("overridden") and not s.get("errors"):
        return "human_review"
    return END


def human_review(s: ScanState) -> dict:
    """Pause until an authorised reviewer records an override (or declines)."""
    answer = interrupt({"scan_id": s["scan_id"], "decision": s["decision"],
                        "question": "Approve this blocked PR? Provide user and mandatory reason."})
    if answer and answer.get("approve") and answer.get("reason") and answer.get("user"):
        ov = get_store().record_override(s["scan_id"], answer["user"], answer["reason"])
        return {"override": ov}
    get_store().save_run({"scan_id": s["scan_id"], "status": "completed", "review": "override declined"})
    return {}


def route_after_review(s: ScanState) -> str:
    return "decide_pr" if s.get("override") else END


def fail(s: ScanState) -> dict:
    """Fail closed: record the error, and in PR mode post a failing check."""
    errors = s.get("errors") or []
    if s.get("report_status") == "defects":
        errors = errors + [f"report validation failed after {s.get('retry_count', 0)} attempt(s): "
                           f"{(s.get('report_defects') or [])[:3]}"]
    gate = invoke("pr_gate", "decide_pr", {"findings": s.get("validated_findings", []), "scan_ok": False,
                                           "error": "; ".join(errors)[:500]})
    if s.get("mode") == "pr":
        metrics.PR_DECISIONS.labels("fail_closed").inc()
    for code in {metrics.classify_error(e) for e in errors} or {"INTERNAL_ERROR"}:
        metrics.ERRORS.labels(code).inc()
    if s.get("mode") == "pr" and s.get("started_at"):
        metrics.PR_TIME_TO_DECISION.observe((time.time() - s["started_at"]) * 1000)
    if s.get("mode") == "pr" and s.get("pr"):
        invoke("pr_gate", "publish_result", {"pr": s["pr"], "gate": gate, "findings": []})
    get_store().save_run({"scan_id": s["scan_id"], "repo": s.get("repo_key"), "mode": s.get("mode"),
                          "status": "failed", "errors": errors, "decision": gate["decision"],
                          "error_codes": sorted({metrics.classify_error(e) for e in errors}),
                          "trace_id": s.get("trace_id")})
    return {"decision": gate, "errors": [] if s.get("errors") else errors}


_DECISION_LABEL = {"APPROVE": "approve", "APPROVE_WITH_WARNINGS": "warn", "BLOCK": "block"}


def _record_decision(s: ScanState, gate: dict) -> None:
    label = "override" if gate.get("overridden") else _DECISION_LABEL.get(gate.get("decision"), "block")
    metrics.PR_DECISIONS.labels(label).inc()
    if not gate.get("overridden") and s.get("started_at"):  # an override is a human decision, not wait time
        metrics.PR_TIME_TO_DECISION.observe((time.time() - s["started_at"]) * 1000)


# which agent does the work in each workflow step (labels cg_step_duration_ms)
STEP_AGENT = {"prepare_repo": "orchestrator", "scan": "scanner", "validate_findings": "validator",
              "build_report": "report", "validate_report": "report_validator", "decide_pr": "pr_gate",
              "publish": "orchestrator", "human_review": "orchestrator", "fail": "orchestrator"}


def _timed_step(name: str, fn):
    agent = STEP_AGENT.get(name, "orchestrator")

    def step(state):
        token = metrics.current_agent.set(agent)
        t0 = time.perf_counter()
        try:
            with tracing.span(f"workflow.node.{name}", carrier=state.get("trace_carrier"),
                              **{"cg.node": name, "cg.agent": agent, "cg.scan_id": state.get("scan_id"),
                                 "cg.retry_count": state.get("retry_count")}) as sp:
                out = fn(state)
                errs = (out or {}).get("errors") if isinstance(out, dict) else None
                if errs:
                    tracing.mark_error(sp, str(errs[0]), metrics.classify_error(str(errs[0])))
                return out
        finally:
            metrics.STEP_DURATION.labels(agent, name).observe((time.perf_counter() - t0) * 1000)
            metrics.current_agent.reset(token)

    step.__name__ = name
    return step


# ------------------------------------------------------------------ graph
def build_graph(checkpointer=None):
    g = StateGraph(ScanState)
    for name, fn in [("prepare_repo", prepare_repo), ("scan", scan), ("validate_findings", validate_findings),
                     ("build_report", build_report), ("validate_report", validate_report),
                     ("decide_pr", decide_pr), ("publish", publish), ("human_review", human_review), ("fail", fail)]:
        g.add_node(name, _timed_step(name, fn))
    g.add_edge(START, "prepare_repo")
    g.add_conditional_edges("prepare_repo", fan_out, ["scan", "fail"])
    g.add_edge("scan", "validate_findings")
    g.add_conditional_edges("validate_findings", lambda s: "fail" if s.get("errors") else "build_report",
                            ["build_report", "fail"])
    g.add_edge("build_report", "validate_report")
    g.add_conditional_edges("validate_report", route_after_report_check,
                            ["decide_pr", "publish", "build_report", "fail"])
    g.add_edge("decide_pr", "publish")
    g.add_conditional_edges("publish", route_after_publish, ["human_review", END])
    g.add_conditional_edges("human_review", route_after_review, ["decide_pr", END])
    g.add_edge("fail", END)
    return g.compile(checkpointer=checkpointer)


_APP = None


def get_app():
    """Compiled graph with a durable SQLite checkpointer (falls back to in-memory)."""
    global _APP
    if _APP is None:
        try:
            from langgraph.checkpoint.sqlite import SqliteSaver

            path = get_settings().data_path / "checkpoints.sqlite"
            path.parent.mkdir(parents=True, exist_ok=True)
            saver = SqliteSaver(sqlite3.connect(str(path), check_same_thread=False))
        except ImportError:
            from langgraph.checkpoint.memory import InMemorySaver

            saver = InMemorySaver()
        _APP = build_graph(saver)
    return _APP


def _repo_key(repo: str, pr: dict | None) -> str:
    if pr:
        return f"{pr['owner']}/{pr['repo']}"
    m = re.search(r"github\.com[:/](.+?)(\.git)?$", repo)
    return m.group(1) if m else PurePosixPath(repo.replace("\\", "/")).name or repo


def run_scan(scan_id: str, repo: str, ref: str = "HEAD", mode: str = "full", files: list | None = None,
             pr: dict | None = None, **extra: Any) -> dict:
    tracing.setup_tracing()  # idempotent; also gives CLI runs a trace id
    with tracing.span("scan.run", **{"cg.scan_id": scan_id, "cg.mode": mode, "cg.repository": _repo_key(repo, pr),
                                    "cg.pr_number": (pr or {}).get("number")}) as root:
        return _run_scan(root, scan_id, repo, ref, mode, files, pr, **extra)


def _run_scan(root, scan_id: str, repo: str, ref: str, mode: str, files: list | None, pr: dict | None,
              **extra: Any) -> dict:
    correlation_id.set(scan_id)
    trace_id = tracing.current_trace_id()
    get_store().save_run({"scan_id": scan_id, "repo": _repo_key(repo, pr), "mode": mode, "status": "running",
                          "trace_id": trace_id})
    started = time.time()
    state: ScanState = {"scan_id": scan_id, "repo": repo, "ref": ref, "mode": mode, "pr": pr or {},
                        "requested_files": files, "repo_key": _repo_key(repo, pr), "retry_count": 0,
                        "candidate_findings": [], "errors": [], "started_at": started,
                        "trace_carrier": tracing.inject_carrier(), "trace_id": trace_id,
                        "deadline": started + get_settings().scan_time_budget_seconds, **extra}
    config = {"configurable": {"thread_id": scan_id}, "recursion_limit": 50}
    mode_label = "pr" if mode == "pr" else "full"
    metrics.SCANS_IN_PROGRESS.labels(mode_label).inc()
    status = "failed"
    try:
        result = get_app().invoke(state, config)
        status = scan_outcome(scan_id)
        if status != "ok":
            run = get_store().get_run(scan_id) or {}
            tracing.mark_error(root, "; ".join(run.get("errors") or [status])[:300],
                               "SCAN_TIMEOUT" if status == "timeout" else (run.get("error_codes") or [None])[0])
    except Exception as e:
        log.exception("workflow crashed")
        code = metrics.classify_error(str(e))
        metrics.ERRORS.labels(code).inc()
        if mode == "pr":
            metrics.PR_DECISIONS.labels("fail_closed").inc()
        get_store().save_run({"scan_id": scan_id, "status": "failed", "errors": [str(e)], "decision": "BLOCK",
                              "error_codes": [code], "trace_id": trace_id})
        raise
    finally:
        metrics.SCANS_IN_PROGRESS.labels(mode_label).dec()
        metrics.SCANS.labels(mode_label, status).inc()
        metrics.SCAN_DURATION.labels(mode_label).observe((time.time() - started) * 1000)
        root.set_attribute("cg.status", status)
        log.info(f"scan finished: status={status} duration_ms={int((time.time() - started) * 1000)}")
        if mode != "pr":
            repo_tools.cleanup(scan_id)
    return result


def scan_outcome(scan_id: str) -> str:
    """ok | failed | timeout, for cg_scans_total (a blocked PR is still a successful scan)."""
    run = get_store().get_run(scan_id) or {}
    if run.get("status") != "failed":
        return "ok"
    errors = " ".join(run.get("errors") or []).lower()
    return "timeout" if "time budget" in errors else "failed"


def resume_review(scan_id: str, user: str, reason: str, approve: bool = True) -> dict:
    config = {"configurable": {"thread_id": scan_id}, "recursion_limit": 50}
    with tracing.span("scan.review", **{"cg.scan_id": scan_id, "cg.approve": approve}):
        get_store().save_run({"scan_id": scan_id, "review_trace_id": tracing.current_trace_id()})
        result = get_app().invoke(Command(resume={"approve": approve, "user": user, "reason": reason}), config)
    repo_tools.cleanup(scan_id)
    return result

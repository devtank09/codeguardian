"""PR Gate Agent: apply the deterministic policy and publish check run + review to GitHub."""
from __future__ import annotations

from common.models import Finding, GateDecision, GateResult
from agents.pr_gate.policy import decide
from mcp_servers.github_mcp import tools as gh


def decide_pr(payload: dict) -> dict:
    """A2A skill: validated PR findings -> gate result (APPROVE / APPROVE_WITH_WARNINGS / BLOCK)."""
    findings = [Finding(**f) for f in payload.get("findings", [])]
    return decide(findings, scan_ok=payload.get("scan_ok", True), report_ok=payload.get("report_ok", True),
                  error=payload.get("error"), override=payload.get("override")).model_dump(mode="json")


def _summary(gate: GateResult, findings: list[Finding], report_url: str | None) -> str:
    c = gate.counts
    lines = [f"### CodeGuardian AI: **{gate.decision.value}**", "",
             f"critical: {c.get('critical', 0)} · major: {c.get('major', 0)} · minor: {c.get('minor', 0)} · info: {c.get('info', 0)}",
             "", *[f"- {r}" for r in gate.reasons]]
    blocking = [f for f in findings if f.id in gate.blocking]
    if blocking:
        lines += ["", "| ID | Severity | Location | Issue |", "|---|---|---|---|"]
        lines += [f"| {f.id} | {f.severity.value} | `{f.file_path}:{f.start_line}` | {f.title} ({f.cwe or f.rule_id}) |"
                  for f in blocking[:30]]
    if report_url:
        lines += ["", f"Full report: {report_url}"]
    return "\n".join(lines)


def publish_result(payload: dict) -> dict:
    """A2A skill: post check-run conclusion, annotations and review for a PR."""
    pr = payload["pr"]
    gate = GateResult(**payload["gate"])
    findings = [Finding(**f) for f in payload.get("findings", [])]
    summary = _summary(gate, findings, payload.get("report_url"))
    level = {"critical": "failure", "major": "failure", "minor": "warning", "info": "notice"}
    annotations = [{"path": f.file_path, "start_line": f.start_line, "end_line": f.end_line,
                    "annotation_level": level[f.severity.value], "title": f"{f.id} {f.title}"[:255],
                    "message": f"{f.explanation}\nFix: {f.suggested_fix}"[:64000]}
                   for f in findings if f.severity.value != "info"]
    blocked = gate.decision == GateDecision.BLOCK
    out = {}
    if pr.get("check_run_id"):
        out["check"] = gh.update_check_run(pr["owner"], pr["repo"], pr["check_run_id"],
                                           "failure" if blocked else "success",
                                           f"CodeGuardian AI: {gate.decision.value}", summary, annotations)
    out["review"] = gh.submit_review(pr["owner"], pr["repo"], pr["number"],
                                     "REQUEST_CHANGES" if blocked else "APPROVE", summary)
    return out

"""Report Generator Agent: group, de-duplicate and explain findings; build JSON/HTML/PDF (§7)."""
from __future__ import annotations

import html
import io
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from pydantic import BaseModel

from common.config import get_settings
from common.llm import UNTRUSTED_DATA_RULE, get_chat_model
from common.logging_utils import get_logger, mask_secret
from common.models import SEVERITY_ORDER, Category, Finding, Severity

TEMPLATES = Path(__file__).parent / "templates"
SEVERITIES = [s.value for s in Severity]
CATEGORIES = [c.value for c in Category]
log = get_logger("report_agent")
_env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html", "j2"]))


def _risk(counts: dict) -> str:
    if counts.get("critical"):
        return "Critical"
    if counts.get("major"):
        return "High"
    if counts.get("minor"):
        return "Medium"
    return "Low"


# Defects raised by the deterministic report checks: the finding itself is unverifiable -> drop it.
MECHANICAL_DEFECTS = ("duplicate finding id", "missing fields", "invalid severity", "malformed",
                      "file path does not exist", "line range", "evidence not found")


class _TextFix(BaseModel):
    id: str
    explanation: str
    suggested_fix: str


class _TextFixes(BaseModel):
    fixes: list[_TextFix] = []


def _split_defects(defects: list[str]) -> tuple[set[str], dict[str, list[str]]]:
    """-> (ids to drop, {id: [wording problems to repair]})."""
    drop, repair = set(), {}
    for d in defects:
        if not d.startswith("CG-"):
            continue
        fid, _, problem = d.partition(":")
        fid = fid.strip()
        if any(m in problem for m in MECHANICAL_DEFECTS):
            drop.add(fid)
        else:
            repair.setdefault(fid, []).append(problem.strip())
    return drop, repair


def _repair_text(findings: list[Finding], problems: dict[str, list[str]]) -> dict[str, dict]:
    """Rewrite explanation/suggested_fix of flagged findings with the LLM, grounded in the evidence.
    Location, evidence, severity and category are never changed (golden rule 1)."""
    targets = [f for f in findings if f.id in problems]
    llm = get_chat_model()
    if not targets or llm is None:
        return {}
    items = [{"id": f.id, "title": f.title, "file_path": f.file_path,
              "evidence": mask_secret(f.evidence), "explanation": f.explanation,
              "suggested_fix": f.suggested_fix, "reviewer_problems": problems[f.id]} for f in targets]
    msgs = [("system", "You fix wording in a security code-scan report. For each item rewrite `explanation` and "
                       "`suggested_fix` so they are correct and specific to the given evidence and address the "
                       "reviewer problems. Keep each under 400 characters. Never invent file paths, line numbers, "
                       "CVEs or secret values. Return one entry per id. " + UNTRUSTED_DATA_RULE),
            ("human", json.dumps(items, indent=1))]
    try:
        res = llm.with_structured_output(_TextFixes).invoke(msgs)
    except Exception as e:  # keep original text; the validator will flag it again -> fail closed
        log.warning(f"report text repair skipped: {e}")
        return {}
    return {x.id: {"explanation": x.explanation[:1000], "suggested_fix": x.suggested_fix[:1000]}
            for x in res.fixes if x.id in problems and x.explanation.strip() and x.suggested_fix.strip()}


def build_report(payload: dict) -> dict:
    """A2A skill: validated findings (+ scan metadata) -> structured report draft (JSON).
    On a retry, `defects` from the report validator are applied: findings with unverifiable evidence are
    dropped; findings with wrong wording get their explanation / fix rewritten (kept in `text_overrides`)."""
    meta = payload.get("meta", {})
    drop_ids, problems = _split_defects(payload.get("defects", []))
    overrides: dict[str, dict] = dict(payload.get("text_overrides") or {})
    findings = []
    for f in payload.get("validated", []):
        if f["id"] in drop_ids:
            continue
        findings.append(Finding(**{**f, **overrides.get(f["id"], {})}))
    repaired = _repair_text(findings, problems)
    if repaired:
        overrides.update(repaired)
        findings = [f.model_copy(update=repaired[f.id]) if f.id in repaired else f for f in findings]
    # de-duplicate by fingerprint (keep first = highest severity after sort)
    seen, unique = set(), []
    for f in sorted(findings, key=lambda x: (SEVERITY_ORDER[x.severity], x.file_path, x.start_line)):
        if f.fingerprint not in seen:
            seen.add(f.fingerprint)
            unique.append(f)
    suppressed = [Finding(**f) for f in payload.get("suppressed", [])]
    sev_counts = Counter(f.severity.value for f in unique)
    cat_counts = Counter(f.category.value for f in unique)
    matrix = {s: {c: sum(1 for f in unique if f.severity.value == s and f.category.value == c) for c in CATEGORIES}
              for s in SEVERITIES}
    file_risk = Counter()
    for f in unique:
        file_risk[f.file_path] += {"critical": 10, "major": 5, "minor": 2, "info": 1}[f.severity.value]
    status_counts = Counter(f.status.value for f in unique)
    status_counts["fixed"] = len(payload.get("fixed", []))
    deps = [f for f in unique if f.tool == "dependency-audit"]
    secrets = [f for f in unique if f.cwe == "CWE-798"]
    findings_json = []
    for f in unique:
        d = f.model_dump(mode="json")
        d["fingerprint"] = f.fingerprint  # computed on raw evidence; used for feedback / suppression
        d["evidence"] = mask_secret(d["evidence"])
        findings_json.append(d)
    return {
        "schema_version": "1.0",
        "executive_summary": {
            "repository": meta.get("repo_display", meta.get("repo")), "branch": meta.get("ref", "HEAD"),
            "commit": meta.get("commit"), "scan_id": meta.get("scan_id"), "mode": meta.get("mode", "full"),
            "scan_date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": meta.get("tools", []), "model": meta.get("model", "none (deterministic mode)"),
            "overall_risk": _risk(sev_counts), "total_findings": len(unique),
            "counts_by_severity": {s: sev_counts.get(s, 0) for s in SEVERITIES},
            "counts_by_category": {c: cat_counts.get(c, 0) for c in CATEGORIES},
            "gate_result": meta.get("gate_result"),
        },
        "scope": {
            "files_scanned": meta.get("files", []), "files_skipped": meta.get("skipped", []),
            "tools_used": meta.get("tools", []), "knowledge_sources": meta.get("knowledge_sources", []),
            "limits": meta.get("limits", {}),
        },
        "overview": {
            "matrix": matrix, "top_risky_files": [{"file": k, "score": v} for k, v in file_risk.most_common(5)],
            "new": status_counts.get("new", 0), "existing": status_counts.get("existing", 0),
            "fixed": status_counts.get("fixed", 0),
        },
        "findings": findings_json,
        "suppressed": [{**f.model_dump(mode="json"), "evidence": mask_secret(f.evidence)} for f in suppressed],
        "fixed": payload.get("fixed", []),
        "dependencies_and_secrets": {
            "vulnerable_packages": [{"id": f.id, "title": f.title, "fix": f.suggested_fix} for f in deps],
            "secrets": [{"id": f.id, "file": f.file_path, "line": f.start_line, "evidence": mask_secret(f.evidence)} for f in secrets],
        },
        "code_quality": {
            "code_smells": cat_counts.get("code_smell", 0),
            "by_rule": dict(Counter(f.rule_id for f in unique if f.category.value == "code_smell")),
        },
        "recommendations": {
            "fix_first": [f.id for f in unique if f.severity.value == "critical"],
            "fix_next": [f.id for f in unique if f.severity.value == "major"],
            "backlog": [f.id for f in unique if f.severity.value in ("minor", "info")],
        },
        "validation_record": None,
        "appendix": {"limitations": [
            "Static analysis plus LLM reasoning; no dynamic testing (DAST).",
            "Primary language Python; JavaScript coverage is limited to a small rule set.",
            "Findings are evidence-checked against the scanned commit only."],
            "config": meta.get("limits", {})},
        "attempt": payload.get("attempt", 0),
        "text_overrides": overrides,  # carried by the orchestrator into the next retry
    }


def render_html(report: dict) -> str:
    return _env.get_template("report.html.j2").render(r=report, severities=SEVERITIES, categories=CATEGORIES)


def render_pdf(report: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle

    st = getSampleStyleSheet()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, title="CodeGuardian AI Report")
    es = report["executive_summary"]
    e = lambda t: html.escape(str(t if t is not None else "-"))  # noqa: E731
    els = [Paragraph("CodeGuardian AI — Scan Report", st["Title"]),
           Paragraph(f"Repository: {e(es['repository'])} | Branch: {e(es['branch'])} | Scan: {e(es['scan_id'])}", st["Normal"]),
           Paragraph(f"Date: {e(es['scan_date'])} | Overall risk: <b>{e(es['overall_risk'])}</b> | "
                     f"Gate: {e((es.get('gate_result') or {}).get('decision', 'n/a'))}", st["Normal"]),
           Spacer(1, 10), Paragraph("Findings overview", st["Heading2"])]
    data = [["Severity"] + CATEGORIES + ["Total"]]
    for s in SEVERITIES:
        row = report["overview"]["matrix"][s]
        data.append([s] + [row[c] for c in CATEGORIES] + [sum(row.values())])
    t = Table(data)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f3864")),
                           ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.4, colors.grey)]))
    els += [t, Spacer(1, 10), Paragraph("Detailed findings", st["Heading2"])]
    for f in report["findings"]:
        els.append(Paragraph(f"<b>{e(f['id'])}: {e(f['title'])}</b>", st["Heading4"]))
        els.append(Paragraph(f"{e(f['category'])} | {e(f['severity'])} | confidence {f['confidence']:.2f} | "
                             f"{e(f['file_path'])} lines {f['start_line']}-{f['end_line']} | {e(f.get('cwe'))} {e(f.get('owasp'))}",
                             st["Normal"]))
        els.append(Preformatted(f["evidence"][:800], st["Code"]))
        els.append(Paragraph(e(f["explanation"]), st["Normal"]))
        els.append(Paragraph(f"<i>Fix:</i> {e(f['suggested_fix'])}", st["Normal"]))
    if report.get("suppressed"):
        els.append(Paragraph("Suppressed findings", st["Heading2"]))
        for f in report["suppressed"]:
            els.append(Paragraph(f"{e(f['title'])} — {e(f['file_path'])}:{f['start_line']} — {e(f.get('validation_note'))}", st["Normal"]))
    vr = report.get("validation_record") or {}
    els += [Paragraph("Validation record", st["Heading2"]),
            Paragraph(f"Approved: {e(vr.get('approved'))} by {e(vr.get('validator'))}; checks: {e(', '.join(vr.get('checks', [])))}", st["Normal"])]
    doc.build(els)
    return buf.getvalue()


def render_report(payload: dict) -> dict:
    """A2A skill: render a validated report draft to HTML and PDF (PDF base64-encoded)."""
    import base64

    report = payload["report"]
    return {"html": render_html(report), "pdf_b64": base64.b64encode(render_pdf(report)).decode(),
            "json": json.dumps(report, indent=2)}


def report_url(scan_id: str) -> str:
    return f"{get_settings().public_base_url}/scans/{scan_id}/report.html"

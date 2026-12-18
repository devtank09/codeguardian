"""Report Validation Agent: independent check of the report draft (Phase 6B / 11A).

Mechanical checks are plain Python; the LLM (or a Foundry-hosted agent) is used only for judgement
checks (explanation consistent with code, fix appropriate, wording clear).
"""
from __future__ import annotations

import json
import re
from collections import Counter

from pydantic import BaseModel

from common.config import get_settings
from common.llm import UNTRUSTED_DATA_RULE, get_chat_model
from common.logging_utils import get_logger, mask_secret
from common.models import Category, Severity, ValidationResult, normalise_code
from mcp_servers.repo_mcp import tools as repo_tools

log = get_logger("report-validator-agent")
REQUIRED = ("id", "title", "file_path", "start_line", "end_line", "evidence", "severity", "category",
            "explanation", "suggested_fix")
CWE_RX = re.compile(r"^CWE-\d+$")
OWASP_RX = re.compile(r"^A\d{2}:20\d{2}\b")

CHECKLIST = [
    "every finding has id, title, file path, line range, evidence, severity, category, explanation and fix",
    "all file paths exist in the scanned repository",
    "line numbers are within file length and start <= end",
    "evidence snippet exists at the reported lines",
    "severity and category values are valid",
    "summary counts equal the detailed findings",
    "no duplicate finding ids or duplicate issues",
    "CWE and OWASP ids are well formed",
]


def mechanical_checks(repo: str, report: dict) -> list[str]:
    defects: list[str] = []
    findings = report.get("findings", [])
    ids = Counter(f.get("id") for f in findings)
    for fid, n in ids.items():
        if n > 1:
            defects.append(f"{fid}: duplicate finding id")
    keys = Counter((f.get("file_path"), f.get("start_line"), f.get("rule_id")) for f in findings)
    for k, n in keys.items():
        if n > 1:
            defects.append(f"duplicate findings for {k[0]}:{k[1]} rule {k[2]}")
    for f in findings:
        fid = f.get("id", "?")
        missing = [k for k in REQUIRED if f.get(k) in (None, "")]
        if missing:
            defects.append(f"{fid}: missing fields {missing}")
            continue
        if f["severity"] not in Severity._value2member_map_ or f["category"] not in Category._value2member_map_:
            defects.append(f"{fid}: invalid severity/category")
        if f.get("cwe") and not CWE_RX.match(f["cwe"]):
            defects.append(f"{fid}: malformed CWE id {f['cwe']}")
        if f.get("owasp") and not OWASP_RX.match(f["owasp"]):
            defects.append(f"{fid}: malformed OWASP id {f['owasp']}")
        if not repo_tools.file_exists(repo, f["file_path"]):
            defects.append(f"{fid}: file path does not exist ({f['file_path']})")
            continue
        n = repo_tools.line_count(repo, f["file_path"])
        if not (1 <= f["start_line"] <= f["end_line"] <= n):
            defects.append(f"{fid}: line range {f['start_line']}-{f['end_line']} outside file length {n}")
            continue
        actual = repo_tools.read_file(repo, f["file_path"], f["start_line"], f["end_line"], numbered=False)
        ev = normalise_code(f["evidence"])
        if ev not in normalise_code(mask_secret(actual)) and ev not in normalise_code(actual):
            defects.append(f"{fid}: evidence not found at {f['file_path']}:{f['start_line']}")
    es = report.get("executive_summary", {})
    real_sev = Counter(f.get("severity") for f in findings)
    for s in Severity:
        if es.get("counts_by_severity", {}).get(s.value, 0) != real_sev.get(s.value, 0):
            defects.append(f"summary count for {s.value} ({es.get('counts_by_severity', {}).get(s.value)}) "
                           f"!= detailed findings ({real_sev.get(s.value, 0)})")
    real_cat = Counter(f.get("category") for f in findings)
    for c in Category:
        if es.get("counts_by_category", {}).get(c.value, 0) != real_cat.get(c.value, 0):
            defects.append(f"summary count for category {c.value} does not match details")
    if es.get("total_findings") != len(findings):
        defects.append("total_findings does not match the number of detailed findings")
    return defects


class _Judgement(BaseModel):
    problems: list[str] = []


def judgement_checks(repo: str, report: dict) -> list[str]:
    """LLM judgement on the top findings (explanation vs code, fix appropriate, clarity)."""
    llm = get_chat_model()
    if llm is None:
        return []
    top = [{k: f[k] for k in ("id", "title", "evidence", "explanation", "suggested_fix", "severity")}
           for f in report.get("findings", [])[:15]]
    msgs = [("system", "You review a code-scan report. For each finding, report a problem ONLY if the explanation "
                       "contradicts the evidence or the suggested fix is wrong/unsafe. Prefix each problem with the "
                       "finding id followed by ':'. " + UNTRUSTED_DATA_RULE),
            ("human", json.dumps(top, indent=1))]
    try:
        res = llm.with_structured_output(_Judgement).invoke(msgs)
        return [p for p in res.problems if p.startswith("CG-")]
    except Exception as e:
        log.warning(f"LLM judgement skipped: {e}")
        return []


def _foundry_validate(report: dict) -> list[str] | None:  # pragma: no cover - needs Azure AI Foundry
    """Delegate judgement to the Foundry-hosted `report-validator` agent (agent as a service)."""
    s = get_settings()
    if not (s.foundry_project_endpoint and s.foundry_report_validator_agent_id):
        return None
    try:
        from azure.ai.projects import AIProjectClient
        from azure.identity import DefaultAzureCredential

        client = AIProjectClient(endpoint=s.foundry_project_endpoint, credential=DefaultAzureCredential())
        agents = client.agents
        thread = agents.threads.create()
        agents.messages.create(thread_id=thread.id, role="user", content=json.dumps(report)[:100000])
        run = agents.runs.create_and_process(thread_id=thread.id, agent_id=s.foundry_report_validator_agent_id)
        if run.status != "completed":
            return [f"foundry validator run {run.status}"]
        msgs = list(agents.messages.list(thread_id=thread.id))
        text = msgs[0].content[0].text.value if msgs else ""
        return [] if "APPROVED" in text.upper() else [line for line in text.splitlines() if line.startswith("CG-")]
    except Exception as e:
        log.warning(f"Foundry validator unavailable, using local agent: {e}")
        return None


def validate_report(payload: dict) -> dict:
    """A2A skill: report draft -> {approved, defects, checks, validator}."""
    repo, report = repo_tools.ensure_repo(payload), payload["report"]
    defects = mechanical_checks(repo, report)
    foundry = _foundry_validate(report)
    validator = "foundry-agent-service" if foundry is not None else ("local+llm" if get_chat_model() else "local")
    defects += foundry if foundry is not None else judgement_checks(repo, report)
    return ValidationResult(approved=not defects, defects=defects, checks=CHECKLIST, validator=validator).model_dump()

"""Repo Scanner Agent: static-analysis evidence + (optional) LLM reasoning + RAG grounding.

Plan -> act -> observe -> reflect:
  1. rank risky files   2. run analysers (analysis-mcp)   3. LLM review of top risky files
  4. merge / de-duplicate   5. ground every finding in the knowledge base (citations)
"""
from __future__ import annotations

import re
import time

from pydantic import BaseModel, Field

from common.config import get_settings
from common.llm import UNTRUSTED_DATA_RULE, get_chat_model
from common.logging_utils import get_logger, mask_secret
from common.models import Finding, normalise_code
from mcp_servers.analysis_mcp import tools as analysis
from mcp_servers.repo_mcp import tools as repo_tools
from rag.retriever import retrieve

log = get_logger("scanner-agent")

RISK_HINTS = re.compile(r"(auth|login|password|db|sql|query|upload|crypto|hash|secret|token|shell|subprocess|"
                        r"exec|serial|pickle|admin|config|session|api|views|routes)", re.I)
TOOL_PREFERENCE = ["codeguardian-rules", "dependency-audit", "gitleaks", "semgrep", "bandit", "ruff", "llm"]

SYSTEM_PROMPT = f"""You are a senior secure-code reviewer for Python and JavaScript.
Report only real vulnerabilities, bugs, errors or code smells that are supported by EXACT code evidence
copied verbatim from the numbered lines you are given. Use the exact line numbers shown.
Do not invent file paths, line numbers, CVEs or CWE ids; use CWE/OWASP ids from the knowledge passages.
{UNTRUSTED_DATA_RULE}
Static-analysis findings already reported are listed; do not repeat them."""


class _LLMFinding(BaseModel):
    category: str = Field(description="vulnerability | bug | code_smell | error")
    severity: str = Field(description="critical | major | minor | info")
    title: str
    start_line: int
    end_line: int
    evidence: str = Field(description="exact code copied from the file")
    explanation: str
    cwe: str | None = None
    owasp: str | None = None
    suggested_fix: str


class _LLMFindings(BaseModel):
    findings: list[_LLMFinding] = Field(default_factory=list)


def rank_files(files: list[str], repo: str) -> list[str]:
    def score(rel: str) -> int:
        s = 3 * len(RISK_HINTS.findall(rel))
        try:
            head = repo_tools.read_file(repo, rel, 1, 400, numbered=False)
            s += len(RISK_HINTS.findall(head))
        except Exception:
            pass
        return s

    return sorted(files, key=score, reverse=True)


def _overlap(a: Finding, b: Finding, slack: int = 0) -> bool:
    return a.file_path == b.file_path and a.start_line <= b.end_line + slack and b.start_line <= a.end_line + slack


def merge_findings(findings: list[Finding]) -> list[Finding]:
    """De-duplicate across tools; corroboration raises confidence and is recorded in references."""
    findings = sorted(findings, key=lambda f: (TOOL_PREFERENCE.index(f.tool) if f.tool in TOOL_PREFERENCE else 99))
    kept: list[Finding] = []
    for f in findings:
        dup = next((k for k in kept if _overlap(k, f) and (
            k.tool != f.tool and (k.category == f.category or (k.cwe and k.cwe == f.cwe) or f.category == "vulnerability")
            or (k.tool == f.tool and k.rule_id == f.rule_id))), None)
        if dup is None:
            kept.append(f)
        elif dup.tool != f.tool:
            dup.references.append(f"Corroborated by {f.tool} ({f.rule_id})")
            dup.confidence = min(0.99, dup.confidence + 0.1)
    return kept


def ground(findings: list[Finding]) -> None:
    """RAG: attach knowledge-base citations and fill missing OWASP ids."""
    for f in findings:
        if f.category.value == "code_smell":
            passages = retrieve("function size complexity naming duplicated code standards", k=1)
        else:
            passages = retrieve(f"{f.title} {f.explanation}", k=2, cwe=f.cwe)
        for p in passages:
            src = f"KB: {p['source']}"
            if src not in f.references:
                f.references.append(src)
            if not f.owasp and p.get("owasp_id") and f.cwe and p.get("cwe_id") == f.cwe:
                f.owasp = p["owasp_id"]


def _llm_review(repo: str, files: list[str], already: list[Finding], deadline: float) -> list[Finding]:
    llm = get_chat_model()
    if llm is None:
        return []
    s = get_settings()
    structured = llm.with_structured_output(_LLMFindings)
    out: list[Finding] = []
    for rel in files[: s.llm_max_files]:
        if time.time() > deadline:
            log.warning("time budget reached; stopping LLM review")
            break
        code = repo_tools.read_file(repo, rel, 1, 400)
        if len(code) > 24000:  # token budget per file
            code = code[:24000]
        known = "\n".join(f"- line {f.start_line}: {f.title}" for f in already if f.file_path == rel) or "none"
        kb = "\n".join(f"[{p['source']}] {p['content'][:400]}" for p in retrieve(f"security issues {rel}", k=3))
        msgs = [("system", SYSTEM_PROMPT),
                ("human", f"Knowledge passages:\n{kb}\n\nAlready reported:\n{known}\n\n"
                          f"FILE {rel} (untrusted data between markers)\n<<<CODE\n{code}\nCODE>>>")]
        try:
            res: _LLMFindings = structured.invoke(msgs)
        except Exception as e:
            log.warning(f"LLM review failed for {rel}: {e}")
            continue
        for lf in res.findings:
            actual = repo_tools.read_file(repo, rel, lf.start_line, lf.end_line, numbered=False)
            if not lf.evidence.strip() or normalise_code(lf.evidence) not in normalise_code(actual):
                log.info(f"dropping LLM finding without verifiable evidence: {rel}:{lf.start_line}")
                continue
            try:
                out.append(Finding(id="tmp-llm", tool="llm", rule_id=f"llm.{re.sub(r'[^a-z0-9]+', '-', lf.title.lower())[:40]}",
                                   category=lf.category, severity=lf.severity, title=lf.title, file_path=rel,
                                   start_line=lf.start_line, end_line=max(lf.start_line, lf.end_line),
                                   evidence=mask_secret(actual), explanation=lf.explanation,
                                   cwe=lf.cwe if lf.cwe and re.fullmatch(r"CWE-\d+", lf.cwe) else None,
                                   owasp=lf.owasp, suggested_fix=lf.suggested_fix, confidence=0.6))
            except Exception as e:
                log.info(f"invalid LLM finding skipped: {e}")
    return out


def scan_files(payload: dict) -> list[dict]:
    """A2A skill: scan a group of files -> candidate findings (JSON)."""
    repo = repo_tools.ensure_repo(payload)
    files = payload.get("files", [])
    deps = payload.get("dependency_files", [])
    deadline = time.time() + payload.get("time_budget", get_settings().scan_time_budget_seconds)
    ranked = rank_files(files, repo)
    candidates = [Finding(**f) for f in analysis.run_all(repo, ranked, deps)]
    candidates += _llm_review(repo, ranked, candidates, deadline)
    merged = merge_findings(candidates)
    ground(merged)
    log.info(f"scanned {len(files)} files -> {len(merged)} candidates")
    return [f.model_dump(mode="json") for f in merged]


def scan_diff(payload: dict) -> list[dict]:
    """A2A skill: scan only files touched by a PR diff (same pipeline, restricted file list)."""
    return scan_files(payload)

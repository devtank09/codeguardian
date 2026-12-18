"""Deterministic PR gate policy (§4.4). Code, not the LLM, makes the final decision."""
from __future__ import annotations

from collections import Counter

from common.models import Finding, GateDecision, GateResult

BLOCKING_SEVERITIES = {"critical", "major"}
BLOCKING_CATEGORIES = {"vulnerability", "bug", "error"}


def decide(findings: list[Finding], scan_ok: bool = True, report_ok: bool = True,
           error: str | None = None, override: dict | None = None) -> GateResult:
    counts = dict(Counter(f.severity.value for f in findings))
    if override:
        return GateResult(decision=GateDecision.APPROVE, overridden=True, counts=counts,
                          reasons=[f"Reviewer override by {override['user']}: {override['reason']}"])
    if not scan_ok or not report_ok:
        reason = error or ("report validation failed" if not report_ok else "scan failed")
        return GateResult(decision=GateDecision.BLOCK, counts=counts,
                          reasons=[f"Fail closed: {reason}. Human re-run required."])
    blocking = [f for f in findings if f.validated and f.severity.value in BLOCKING_SEVERITIES
                and f.category.value in BLOCKING_CATEGORIES]
    if blocking:
        return GateResult(decision=GateDecision.BLOCK, counts=counts, blocking=[f.id for f in blocking],
                          reasons=[f"{len(blocking)} blocking finding(s) (critical/major vulnerability, bug or error)"])
    if findings:
        return GateResult(decision=GateDecision.APPROVE_WITH_WARNINGS, counts=counts, warnings=[f.id for f in findings],
                          reasons=["Only minor findings or code smells"])
    return GateResult(decision=GateDecision.APPROVE, counts=counts, reasons=["No findings"])

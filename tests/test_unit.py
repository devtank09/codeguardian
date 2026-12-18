"""Unit: schema validation, path safety, severity mapping, gate policy."""
import pytest
from pydantic import ValidationError

from agents.pr_gate.policy import decide
from common.logging_utils import mask_secret
from common.models import Finding, GateDecision
from mcp_servers.repo_mcp import tools as repo


def _f(sev="critical", cat="vulnerability", **kw):
    base = dict(id="CG-0001", category=cat, severity=sev, title="t", file_path="a.py", start_line=1, end_line=1,
                evidence="x", explanation="e", suggested_fix="f", validated=True)
    return Finding(**{**base, **kw})


def test_finding_validates_sample_json():
    f = Finding.model_validate({"id": "CG-0007", "category": "vulnerability", "severity": "critical",
                                "title": "SQL injection", "file_path": "app/db/users.py", "start_line": 42,
                                "end_line": 47, "evidence": "q = '%s' % n", "explanation": "x",
                                "cwe": "CWE-89", "owasp": "A03:2021 Injection", "suggested_fix": "param"})
    assert f.severity.value == "critical" and not f.validated


def test_finding_rejects_bad_enum():
    with pytest.raises(ValidationError):
        _f(sev="catastrophic")


def test_fingerprint_stable_across_whitespace_and_line_moves():
    a = _f(evidence="x  =  1", start_line=3, end_line=3)
    b = _f(evidence="x = 1", start_line=30, end_line=30)
    assert a.fingerprint == b.fingerprint


def test_path_traversal_rejected():
    with pytest.raises(ValueError):
        repo.read_file("..", "etc/passwd")
    with pytest.raises(ValueError):
        repo.list_files("../..")


@pytest.mark.parametrize("sev,cat,expected", [
    ("critical", "vulnerability", GateDecision.BLOCK), ("major", "bug", GateDecision.BLOCK),
    ("major", "error", GateDecision.BLOCK), ("minor", "vulnerability", GateDecision.APPROVE_WITH_WARNINGS),
    ("info", "code_smell", GateDecision.APPROVE_WITH_WARNINGS)])
def test_gate_policy(sev, cat, expected):
    assert decide([_f(sev=sev, cat=cat)]).decision == expected


def test_gate_no_findings_approves_and_failure_blocks():
    assert decide([]).decision == GateDecision.APPROVE
    assert decide([], scan_ok=False, error="timeout").decision == GateDecision.BLOCK
    assert decide([], report_ok=False).decision == GateDecision.BLOCK


def test_gate_override_is_recorded():
    r = decide([_f()], override={"user": "lead", "reason": "hotfix"})
    assert r.decision == GateDecision.APPROVE and r.overridden


def test_secret_masking():
    out = mask_secret('PASSWORD = "SuperSecret!2024"  key=AKIAIOSFODNN7EXAMPLE')
    assert "SuperSecret!2024" not in out and "AKIAIOSFODNN7EXAMPLE" not in out

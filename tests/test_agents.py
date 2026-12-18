"""Agent level: each agent against fixed inputs."""
from agents.report.agent import build_report
from agents.report_validator.agent import validate_report
from agents.scanner.agent import scan_files
from agents.validator.agent import validate_findings
from memory.store import get_store
from mcp_servers.repo_mcp import tools as repo
from tests.conftest import TEST_REPO


def _setup():
    rid = repo.clone_repo(str(TEST_REPO), repo_id="a")
    inv = repo.inventory(rid)
    cands = scan_files({"repo": rid, "files": inv["files"], "dependency_files": inv["dependency_files"]})
    return rid, cands


def test_scanner_finds_seeded_vulns_and_cites_kb():
    _, cands = _setup()
    vulns = [c for c in cands if c["category"] == "vulnerability"]
    assert len(vulns) >= 9
    sqli = next(c for c in cands if c["cwe"] == "CWE-89")
    assert any(r.startswith("KB:") for r in sqli["references"])


def test_validator_rejects_nonexistent_snippet_and_noise():
    rid, cands = _setup()
    fake = {**cands[0], "evidence": "this code does not exist", "id": "tmp-x"}
    res = validate_findings({"repo": rid, "repo_key": "r", "candidates": cands + [fake]})
    assert any(r["evidence"] == "this code does not exist" for r in res["rejected"])
    assert all(v["validated"] and v["id"].startswith("CG-") for v in res["validated"])
    assert not any(v["rule_id"] in ("bandit.B404", "bandit.B403") for v in res["validated"])


def test_validator_suppresses_feedback_false_positive():
    rid, cands = _setup()
    first = validate_findings({"repo": rid, "repo_key": "r", "candidates": cands})["validated"]
    from common.models import Finding
    target = Finding(**next(f for f in first if f["rule_id"] == "CG-TODO"))
    get_store().add_feedback("r", target.fingerprint, "false_positive", "dev1", "tracked in Jira")
    second = validate_findings({"repo": rid, "repo_key": "r", "candidates": cands})
    assert not any(f["rule_id"] == "CG-TODO" for f in second["validated"])
    assert any(f["rule_id"] == "CG-TODO" for f in second["suppressed"])


def test_report_validator_catches_corrupted_report():
    rid, cands = _setup()
    v = validate_findings({"repo": rid, "repo_key": "r", "candidates": cands})
    report = build_report({"meta": {"scan_id": "x"}, "validated": v["validated"]})
    assert validate_report({"repo": rid, "report": report})["approved"]
    bad = {**report, "findings": report["findings"] + [{**report["findings"][0], "id": "CG-9999",
                                                       "file_path": "fake/path.py"}]}
    res = validate_report({"repo": rid, "report": bad})
    assert not res["approved"]
    assert any("fake/path.py" in d for d in res["defects"])
    assert any("summary count" in d or "total_findings" in d for d in res["defects"])


def test_report_retry_repairs_wording_and_drops_unverifiable(monkeypatch):
    """LLM wording defects -> rewrite text (finding kept); mechanical defects -> finding dropped."""
    import agents.report.agent as ra

    rid, cands = _setup()
    v = validate_findings({"repo": rid, "repo_key": "r", "candidates": cands})
    first, second = v["validated"][0], v["validated"][1]

    class FakeLLM:
        def with_structured_output(self, schema):
            return self

        def invoke(self, msgs):
            return ra._TextFixes(fixes=[ra._TextFix(id=first["id"], explanation="specific explanation",
                                                    suggested_fix="specific fix")])

    monkeypatch.setattr(ra, "get_chat_model", lambda: FakeLLM())
    defects = [f"{first['id']}: The suggested_fix is a copy/paste and does not match the evidence",
               f"{second['id']}: evidence not found at {second['file_path']}:{second['start_line']}"]
    report = build_report({"meta": {"scan_id": "x"}, "validated": v["validated"], "defects": defects})
    by_id = {f["id"]: f for f in report["findings"]}
    assert by_id[first["id"]]["suggested_fix"] == "specific fix"      # repaired, not dropped
    assert by_id[first["id"]]["evidence"] == first["evidence"] or "*" in by_id[first["id"]]["evidence"]
    assert second["id"] not in by_id                                   # unverifiable -> dropped
    assert report["text_overrides"][first["id"]]["suggested_fix"] == "specific fix"
    # overrides persist into the next attempt without calling the LLM again
    monkeypatch.setattr(ra, "get_chat_model", lambda: None)
    again = build_report({"meta": {"scan_id": "x"}, "validated": v["validated"],
                          "text_overrides": report["text_overrides"]})
    assert {f["id"]: f for f in again["findings"]}[first["id"]]["suggested_fix"] == "specific fix"

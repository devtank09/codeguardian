"""Tool level: MCP tool functions return correct, normalised output."""
from common.models import Finding
from mcp_servers.analysis_mcp import tools as analysis
from mcp_servers.repo_mcp import tools as repo
from rag.retriever import retrieve
from tests.conftest import TEST_REPO


def _clone():
    rid = repo.clone_repo(str(TEST_REPO), repo_id="t")
    return rid, repo.inventory(rid)


def test_repo_tools():
    rid, inv = _clone()
    assert "app/db/users.py" in inv["files"] and "requirements.txt" in inv["dependency_files"]
    assert repo.read_file(rid, "app/db/users.py", 11, 11) .startswith("11: ")
    assert repo.search_code(rid, r"pickle\.loads")[0]["file"] == "app/utils/serialization.py"
    assert len(repo.get_file_hash(rid, "app/config.py")) == 64


def test_builtin_output_is_valid_finding_json():
    rid, inv = _clone()
    out = analysis.run_builtin(rid, inv["files"])
    assert out and all(Finding(**f) for f in out)
    rules = {f["rule_id"] for f in out}
    assert {"CG-SQLI", "CG-CMDI", "CG-SECRET", "CG-PICKLE", "CG-WEAKHASH"} <= rules


def test_bandit_output_maps_to_findings():
    rid, inv = _clone()
    out = analysis.run_bandit(rid, inv["files"])
    if not analysis._tool("bandit"):
        assert out == []
        return
    assert out and all(Finding(**f).tool == "bandit" for f in out)


def test_dependency_audit():
    rid, inv = _clone()
    out = analysis.run_dependency_audit(rid, inv["dependency_files"])
    assert len(out) == 1 and "PyYAML" in out[0]["title"] and out[0]["start_line"] == 2


def test_secrets_are_masked_in_evidence():
    rid, inv = _clone()
    secrets = [f for f in analysis.run_builtin(rid, ["app/config.py"]) if f["rule_id"] == "CG-SECRET"]
    assert len(secrets) == 2 and all("SuperSecret!2024" not in f["evidence"] for f in secrets)


QUERIES = [
    ("How should SQL queries be built safely in Python?", "CWE-89"),
    ("How do I run a subprocess without command injection?", "CWE-78"),
    ("Where should passwords and API keys be stored?", "CWE-798"),
    ("Is pickle safe for untrusted data?", "CWE-502"),
    ("Which hash should be used for storing passwords?", "CWE-327"),
    ("What is an off-by-one error in loops?", "CWE-193"),
    ("re.match returns None dereference", "CWE-476"),
    ("file handle not closed resource leak", "CWE-772"),
    ("bare except swallowing exceptions", "CWE-396"),
    ("disabling TLS certificate verification", "CWE-295"),
]


def test_rag_retrieval_quality():
    hits = sum(1 for q, cwe in QUERIES if any(p["cwe_id"] == cwe for p in retrieve(q, k=4)))
    assert hits >= 9, f"only {hits}/10 queries returned the right source"
    assert all(p["source"] for p in retrieve(QUERIES[0][0]))


def test_builtin_rules_avoid_known_false_positives():
    from mcp_servers.analysis_mcp.builtin_rules import analyse_python
    src = (
        "import hashlib, re, httpx\n"
        "def f(c, url, s, cwe):\n"
        "    a = c.get(url).json()\n"
        "    h = hashlib.md5(s, usedforsecurity=False).hexdigest()\n"
        "    m = re.match('x', cwe).group(0) if re.match('x', cwe) else None\n"
        "    with open(url) as fh:\n"
        "        data = fh.read()\n"
        "    return a, h, m, data\n"
    )
    rules = {r["rule_id"] for r in analyse_python("x.py", src)}
    assert not rules & {"CG-NONE-DEREF", "CG-WEAKHASH", "CG-RESOURCE-LEAK", "CG-UNUSED-VAR"}, rules

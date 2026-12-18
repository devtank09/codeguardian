import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
TEST_REPO = ROOT / "test_repo"


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Every test gets its own data/work dirs and offline mode (no Azure, GitHub dry-run)."""
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("WORK_DIR", str(tmp_path / "work"))
    for k in ("AZURE_OPENAI_ENDPOINT", "AZURE_SEARCH_ENDPOINT", "COSMOS_ENDPOINT", "BLOB_ACCOUNT_URL",
              "GITHUB_TOKEN", "API_KEY", "A2A_TOKEN", "SCANNER_AGENT_URL", "VALIDATOR_AGENT_URL",
              "REPORT_AGENT_URL", "REPORT_VALIDATOR_AGENT_URL", "PR_GATE_AGENT_URL", "FOUNDRY_PROJECT_ENDPOINT",
              "AZURE_OPENAI_API_KEY", "AZURE_SEARCH_API_KEY", "COSMOS_KEY", "BLOB_CONNECTION_STRING"):
        monkeypatch.setenv(k, "")
    monkeypatch.setenv("METRICS_PORT", "0")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "test-secret")
    monkeypatch.setenv("GITHUB_DRY_RUN", "true")
    _reset()
    yield tmp_path
    _reset()


def _reset():
    from common.config import get_settings
    from common.llm import get_chat_model
    from memory.store import get_store
    import orchestrator.graph as graph
    from mcp_servers.github_mcp import tools as gh

    get_settings.cache_clear()
    get_chat_model.cache_clear()
    get_store.cache_clear()
    graph._APP = None
    gh.DRY_RUN_LOG.clear()

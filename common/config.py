"""Configuration loader. Values come from environment / .env (never commit real values)."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=PROJECT_ROOT / ".env", extra="ignore")

    azure_openai_endpoint: str = ""
    azure_openai_api_version: str = "2024-10-21"
    azure_openai_chat_deployment: str = "chat"
    azure_openai_embed_deployment: str = "embed"
    azure_openai_api_key: str = ""
    azure_client_id: str = ""

    azure_search_endpoint: str = ""
    azure_search_index: str = "codeguardian-kb"
    azure_search_api_key: str = ""  # local dev only; prefer managed identity
    rag_top_k: int = 5

    cosmos_endpoint: str = ""
    cosmos_key: str = ""  # local dev only
    cosmos_database: str = "codeguardian"
    blob_account_url: str = ""
    blob_connection_string: str = ""  # local dev only
    blob_container: str = "reports"

    github_token: str = ""
    github_webhook_secret: str = ""
    github_dry_run: bool = True

    a2a_token: str = ""
    scanner_agent_url: str = ""
    validator_agent_url: str = ""
    report_agent_url: str = ""
    report_validator_agent_url: str = ""
    pr_gate_agent_url: str = ""

    foundry_project_endpoint: str = ""
    foundry_report_validator_agent_id: str = ""

    work_dir: str = ".data/work"
    data_dir: str = ".data"
    max_files: int = 500
    max_file_bytes: int = 200_000
    llm_max_files: int = 15
    scan_time_budget_seconds: int = 600
    report_max_retries: int = 2
    public_base_url: str = "http://localhost:8000"
    api_key: str = ""
    # observability: internal-only Prometheus port (0 = off)
    metrics_port: int = 0

    @property
    def data_path(self) -> Path:
        p = Path(self.data_dir)
        return p if p.is_absolute() else PROJECT_ROOT / p

    @property
    def work_path(self) -> Path:
        p = Path(self.work_dir)
        return p if p.is_absolute() else PROJECT_ROOT / p

    @property
    def llm_enabled(self) -> bool:
        return bool(self.azure_openai_endpoint)


@lru_cache
def get_settings() -> Settings:
    return Settings()


def search_credential():
    """Search API key if set (local dev), else Entra ID / managed identity."""
    s = get_settings()
    if s.azure_search_api_key:
        from azure.core.credentials import AzureKeyCredential
        return AzureKeyCredential(s.azure_search_api_key)
    from azure.identity import DefaultAzureCredential
    return DefaultAzureCredential(managed_identity_client_id=s.azure_client_id or None)

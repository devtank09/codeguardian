"""report-mcp: persist reports to Blob Storage (if configured) and the local data dir."""
from __future__ import annotations

import json
from pathlib import Path

from common.config import get_settings


def _dir(scan_id: str) -> Path:
    if not scan_id.replace("-", "").isalnum():
        raise ValueError("invalid scan id")
    d = get_settings().data_path / "reports" / scan_id
    d.mkdir(parents=True, exist_ok=True)
    return d


def save_report(scan_id: str, files: dict[str, bytes | str]) -> dict[str, str]:
    """Save report artefacts {name: content}; returns {name: location}."""
    out = {}
    d = _dir(scan_id)
    for name, content in files.items():
        p = d / name
        p.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
        out[name] = str(p)
    s = get_settings()
    if s.blob_account_url or s.blob_connection_string:  # pragma: no cover - needs Azure
        from azure.storage.blob import BlobServiceClient

        if s.blob_connection_string:
            svc = BlobServiceClient.from_connection_string(s.blob_connection_string)
        else:
            from azure.identity import DefaultAzureCredential
            svc = BlobServiceClient(s.blob_account_url, DefaultAzureCredential(managed_identity_client_id=s.azure_client_id or None))
        cont = svc.get_container_client(s.blob_container)
        if not cont.exists():
            cont.create_container()
        for name, content in files.items():
            cont.upload_blob(f"{scan_id}/{name}", content, overwrite=True)
            out[name] = f"{cont.url}/{scan_id}/{name}"
    return out


def get_report(scan_id: str, name: str = "report.json") -> str:
    """Return a stored report artefact (text)."""
    p = _dir(scan_id) / Path(name).name
    return p.read_text(encoding="utf-8") if p.exists() else ""


def list_reports() -> list[str]:
    """List scan ids with stored reports."""
    d = get_settings().data_path / "reports"
    return sorted(p.name for p in d.iterdir()) if d.exists() else []


def load_json(scan_id: str) -> dict:
    t = get_report(scan_id)
    return json.loads(t) if t else {}

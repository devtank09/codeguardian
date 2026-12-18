"""Long-term memory: findings history, developer feedback, runs and gate overrides (§4.5, Phase 7).

Cosmos DB (containers findings / feedback / runs, partition key /repository) when COSMOS_ENDPOINT is
set; otherwise JSON files under DATA_DIR/memory.
"""
from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from functools import lru_cache

from common.config import get_settings

_LOCK = threading.Lock()
FEEDBACK_DECISIONS = {"false_positive", "accepted_risk", "fixed"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _key(repo: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", repo)[-120:]


class LocalStore:
    def __init__(self):
        self.dir = get_settings().data_path / "memory"
        self.dir.mkdir(parents=True, exist_ok=True)

    def _read(self, name: str, default):
        p = self.dir / f"{name}.json"
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else default

    def _write(self, name: str, data) -> None:
        (self.dir / f"{name}.json").write_text(json.dumps(data, indent=2), encoding="utf-8")

    # findings history: {fingerprint: finding-summary}
    def get_history(self, repo: str) -> dict:
        return self._read(f"findings_{_key(repo)}", {})

    def save_history(self, repo: str, history: dict) -> None:
        with _LOCK:
            self._write(f"findings_{_key(repo)}", history)

    def get_feedback(self, repo: str) -> dict:
        return self._read(f"feedback_{_key(repo)}", {})

    def add_feedback(self, repo: str, fingerprint: str, decision: str, user: str, reason: str = "") -> dict:
        if decision not in FEEDBACK_DECISIONS:
            raise ValueError(f"decision must be one of {sorted(FEEDBACK_DECISIONS)}")
        with _LOCK:
            fb = self.get_feedback(repo)
            fb[fingerprint] = {"decision": decision, "user": user, "reason": reason, "timestamp": _now()}
            self._write(f"feedback_{_key(repo)}", fb)
        return fb[fingerprint]

    def save_run(self, run: dict) -> None:
        with _LOCK:
            runs = self._read("runs", {})
            runs[run["scan_id"]] = {**runs.get(run["scan_id"], {}), **run, "updated": _now()}
            self._write("runs", runs)

    def get_run(self, scan_id: str) -> dict | None:
        return self._read("runs", {}).get(scan_id)

    def list_runs(self) -> list[dict]:
        return list(self._read("runs", {}).values())

    def record_override(self, scan_id: str, user: str, reason: str) -> dict:
        ov = {"user": user, "reason": reason, "timestamp": _now()}
        self.save_run({"scan_id": scan_id, "override": ov})
        return ov

    def seen_delivery(self, delivery_id: str) -> bool:
        """Webhook de-duplication: returns True if this delivery id was already processed."""
        with _LOCK:
            seen = self._read("deliveries", [])
            if delivery_id in seen:
                return True
            seen = (seen + [delivery_id])[-1000:]
            self._write("deliveries", seen)
            return False


class CosmosStore(LocalStore):  # pragma: no cover - needs Azure
    def __init__(self):
        super().__init__()
        from azure.cosmos import CosmosClient, PartitionKey
        s = get_settings()
        if s.cosmos_key:  # local dev
            client = CosmosClient(s.cosmos_endpoint, credential=s.cosmos_key)
        else:
            from azure.identity import DefaultAzureCredential
            client = CosmosClient(s.cosmos_endpoint, DefaultAzureCredential(managed_identity_client_id=s.azure_client_id or None))
        db = client.create_database_if_not_exists(s.cosmos_database)
        self.c = {n: db.create_container_if_not_exists(n, PartitionKey(path="/repository"))
                  for n in ("findings", "feedback", "runs")}

    def _get_doc(self, container: str, doc_id: str, repo: str, default):
        try:
            return self.c[container].read_item(doc_id, partition_key=repo)["data"]
        except Exception:
            return default

    def _put_doc(self, container: str, doc_id: str, repo: str, data) -> None:
        self.c[container].upsert_item({"id": doc_id, "repository": repo, "data": data})

    def get_history(self, repo):
        return self._get_doc("findings", _key(repo), repo, {})

    def save_history(self, repo, history):
        self._put_doc("findings", _key(repo), repo, history)

    def get_feedback(self, repo):
        return self._get_doc("feedback", _key(repo), repo, {})

    def add_feedback(self, repo, fingerprint, decision, user, reason=""):
        if decision not in FEEDBACK_DECISIONS:
            raise ValueError("invalid decision")
        fb = self.get_feedback(repo)
        fb[fingerprint] = {"decision": decision, "user": user, "reason": reason, "timestamp": _now()}
        self._put_doc("feedback", _key(repo), repo, fb)
        return fb[fingerprint]

    def save_run(self, run):
        cur = self.get_run(run["scan_id"]) or {}
        self._put_doc("runs", run["scan_id"], "runs", {**cur, **run, "updated": _now()})

    def get_run(self, scan_id):
        return self._get_doc("runs", scan_id, "runs", None)

    def list_runs(self):
        items = self.c["runs"].query_items("SELECT c.data FROM c WHERE c.id != @d",
                                           parameters=[{"name": "@d", "value": "_deliveries"}],
                                           partition_key="runs")
        return [i["data"] for i in items]

    def seen_delivery(self, delivery_id):
        seen = self._get_doc("runs", "_deliveries", "runs", [])
        if delivery_id in seen:
            return True
        self._put_doc("runs", "_deliveries", "runs", (seen + [delivery_id])[-1000:])
        return False


@lru_cache
def get_store() -> LocalStore:
    return CosmosStore() if get_settings().cosmos_endpoint else LocalStore()

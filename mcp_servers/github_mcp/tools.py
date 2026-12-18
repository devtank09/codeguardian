"""github-mcp tool implementations (REST v3). In dry-run mode write actions are logged, not sent.

Least privilege: read calls use GITHUB_TOKEN (contents:read); write calls (checks, reviews,
comments) need checks:write + pull_requests:write. Use a GitHub App installation token in prod.
"""
from __future__ import annotations

import httpx

from common.config import get_settings
from common.logging_utils import get_logger

log = get_logger("github-mcp")
API = "https://api.github.com"
DRY_RUN_LOG: list[dict] = []  # inspected by tests / demo


def _headers() -> dict:
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if get_settings().github_token:
        h["Authorization"] = f"Bearer {get_settings().github_token}"
    return h


def _write(method: str, url: str, body: dict) -> dict:
    s = get_settings()
    if s.github_dry_run or not s.github_token:
        DRY_RUN_LOG.append({"method": method, "url": url, "body": body})
        log.info(f"[dry-run] {method} {url}")
        return {"id": len(DRY_RUN_LOG), "dry_run": True}
    r = httpx.request(method, f"{API}{url}", json=body, headers=_headers(), timeout=30)
    r.raise_for_status()
    return r.json()


def get_pr_files(owner: str, repo: str, number: int) -> list[dict]:
    """List files changed in a PR: [{filename, status, additions, deletions, patch}]."""
    out, page = [], 1
    while True:
        r = httpx.get(f"{API}/repos/{owner}/{repo}/pulls/{number}/files", params={"per_page": 100, "page": page},
                      headers=_headers(), timeout=30)
        r.raise_for_status()
        batch = r.json()
        out += [{k: f.get(k) for k in ("filename", "status", "additions", "deletions", "patch")} for f in batch]
        if len(batch) < 100:
            return out
        page += 1


def get_pr_diff(owner: str, repo: str, number: int) -> str:
    """Unified diff of a PR."""
    h = {**_headers(), "Accept": "application/vnd.github.v3.diff"}
    r = httpx.get(f"{API}/repos/{owner}/{repo}/pulls/{number}", headers=h, timeout=30)
    r.raise_for_status()
    return r.text


def create_check_run(owner: str, repo: str, head_sha: str, name: str = "CodeGuardian AI") -> dict:
    """Create an in-progress check run on the PR head commit."""
    return _write("POST", f"/repos/{owner}/{repo}/check-runs",
                  {"name": name, "head_sha": head_sha, "status": "in_progress"})


def update_check_run(owner: str, repo: str, check_run_id: int, conclusion: str, title: str, summary: str,
                     annotations: list[dict] | None = None) -> dict:
    """Complete a check run with conclusion success|failure, summary and up to 50 line annotations."""
    body = {"status": "completed", "conclusion": conclusion,
            "output": {"title": title, "summary": summary[:65000], "annotations": (annotations or [])[:50]}}
    return _write("PATCH", f"/repos/{owner}/{repo}/check-runs/{check_run_id}", body)


def submit_review(owner: str, repo: str, number: int, event: str, body: str) -> dict:
    """Submit a PR review: event APPROVE | REQUEST_CHANGES | COMMENT."""
    if event not in ("APPROVE", "REQUEST_CHANGES", "COMMENT"):
        raise ValueError("invalid review event")
    return _write("POST", f"/repos/{owner}/{repo}/pulls/{number}/reviews", {"event": event, "body": body})


def post_comment(owner: str, repo: str, number: int, body: str) -> dict:
    """Post an issue comment on the PR."""
    return _write("POST", f"/repos/{owner}/{repo}/issues/{number}/comments", {"body": body})

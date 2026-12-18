"""repo-mcp tool implementations: sandboxed, read-only repository access (project doc §4.7)."""
from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import uuid
from pathlib import Path

from common.config import get_settings

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", "dist", "build", ".tox"}
CODE_EXT = {".py", ".js", ".ts", ".jsx", ".tsx"}
DEP_FILES = {"requirements.txt", "package.json", "pyproject.toml", "Pipfile"}
# Deny-list: never send these to a model / never scan as code (§9)
DENY_PATTERNS = [re.compile(p) for p in (r"(^|/)\.env$", r"\.pem$", r"\.key$", r"(^|/)customer_data/")]


def root() -> Path:
    r = get_settings().work_path.resolve()
    r.mkdir(parents=True, exist_ok=True)
    return r


def _safe(path: str) -> Path:
    base = root()
    p = (base / path).resolve()
    if p != base and base not in p.parents:
        raise ValueError("Path outside workspace")
    return p


def clone_repo(source: str, ref: str = "HEAD", repo_id: str | None = None) -> str:
    """Clone a git URL (or copy a local directory) into the sandbox. Returns the repo id."""
    repo_id = repo_id or f"repo-{uuid.uuid4().hex[:8]}"
    if not re.fullmatch(r"[A-Za-z0-9._-]+", repo_id):
        raise ValueError("invalid repo id")
    dest = _safe(repo_id)
    if dest.exists():
        shutil.rmtree(dest)
    src = Path(source)
    if src.exists() and src.is_dir():
        shutil.copytree(src, dest, ignore=shutil.ignore_patterns(*SKIP_DIRS))
    elif re.match(r"^(https://|git@)", source):
        cmd = ["git", "clone", "--depth", "50", "--no-tags", source, str(dest)]
        subprocess.run(cmd, check=True, capture_output=True, timeout=300)
        if ref and ref != "HEAD":
            subprocess.run(["git", "-C", str(dest), "fetch", "--depth", "50", "origin", ref],
                           capture_output=True, timeout=300)
            subprocess.run(["git", "-C", str(dest), "checkout", "FETCH_HEAD"], check=True,
                           capture_output=True, timeout=120)
    else:
        raise ValueError(f"repository not found: {source}")
    return repo_id


def _is_denied(rel: str) -> bool:
    return any(p.search(rel) for p in DENY_PATTERNS)


def list_files(repo: str, pattern: str = "**/*") -> list[str]:
    """List files (posix relative paths) in a cloned repo matching a glob pattern."""
    base = _safe(repo)
    out = []
    for f in base.glob(pattern):
        if not f.is_file():
            continue
        rel = f.relative_to(base).as_posix()
        if any(part in SKIP_DIRS for part in rel.split("/")) or _is_denied(rel):
            continue
        out.append(rel)
    return sorted(out)


def inventory(repo: str) -> dict:
    """Build a file inventory: code files to scan, dependency manifests and skipped files."""
    s = get_settings()
    scanned, skipped, deps = [], [], []
    for rel in list_files(repo):
        p = _safe(f"{repo}/{rel}")
        name = Path(rel).name
        if name in DEP_FILES:
            deps.append(rel)
        if Path(rel).suffix in CODE_EXT:
            if p.stat().st_size > s.max_file_bytes:
                skipped.append({"file": rel, "reason": "file too large"})
            elif len(scanned) >= s.max_files:
                skipped.append({"file": rel, "reason": "max files reached"})
            else:
                scanned.append(rel)
    return {"files": scanned, "dependency_files": deps, "skipped": skipped}


def read_file(repo: str, path: str, start: int = 1, end: int = 200, numbered: bool = True) -> str:
    """Read a line range (1-based, inclusive) from a file, optionally with line numbers."""
    lines = _safe(f"{repo}/{path}").read_text(encoding="utf-8", errors="ignore").splitlines()
    start = max(1, start)
    chunk = lines[start - 1:end]
    if not numbered:
        return "\n".join(chunk)
    return "\n".join(f"{i}: {line}" for i, line in enumerate(chunk, start))


def line_count(repo: str, path: str) -> int:
    p = _safe(f"{repo}/{path}")
    if not p.is_file():
        return -1
    return len(p.read_text(encoding="utf-8", errors="ignore").splitlines())


def file_exists(repo: str, path: str) -> bool:
    try:
        return _safe(f"{repo}/{path}").is_file()
    except ValueError:
        return False


def search_code(repo: str, regex: str, glob: str = "**/*.py", max_results: int = 100) -> list[dict]:
    """Search code with a regular expression; returns file, line and text."""
    rx = re.compile(regex)
    out = []
    for rel in list_files(repo, glob):
        for i, line in enumerate(read_file(repo, rel, 1, 10**7, numbered=False).splitlines(), 1):
            if rx.search(line):
                out.append({"file": rel, "line": i, "text": line.strip()})
                if len(out) >= max_results:
                    return out
    return out


def get_file_hash(repo: str, path: str) -> str:
    """SHA-256 of a file's content."""
    return hashlib.sha256(_safe(f"{repo}/{path}").read_bytes()).hexdigest()


def repo_path(repo: str) -> Path:
    return _safe(repo)


def cleanup(repo: str) -> None:
    p = _safe(repo)
    if p != root() and p.exists():
        shutil.rmtree(p, ignore_errors=True)


def ensure_repo(payload: dict) -> str:
    """Make sure the sandboxed clone exists locally (agents in separate containers clone lazily)."""
    repo_id = payload["repo"]
    if not _safe(repo_id).exists():
        if not payload.get("source"):
            raise FileNotFoundError(f"repository {repo_id} not present and no source given")
        clone_repo(payload["source"], payload.get("ref", "HEAD"), repo_id=repo_id)
    return repo_id

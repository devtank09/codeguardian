"""Shared typed schema exchanged by every agent (project doc §4.2)."""
from __future__ import annotations

import hashlib
import re
from enum import Enum

from pydantic import BaseModel, Field


class Category(str, Enum):
    VULNERABILITY = "vulnerability"
    BUG = "bug"
    CODE_SMELL = "code_smell"
    ERROR = "error"


class Severity(str, Enum):
    CRITICAL = "critical"
    MAJOR = "major"
    MINOR = "minor"
    INFO = "info"


SEVERITY_ORDER = {Severity.CRITICAL: 0, Severity.MAJOR: 1, Severity.MINOR: 2, Severity.INFO: 3}


class FindingStatus(str, Enum):
    NEW = "new"
    EXISTING = "existing"
    FIXED = "fixed"


class Finding(BaseModel):
    id: str
    category: Category
    severity: Severity
    title: str
    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    evidence: str = Field(description="Exact code snippet from the repo")
    explanation: str
    rule_id: str | None = None  # e.g. Semgrep or Bandit rule
    cwe: str | None = None  # e.g. CWE-89
    owasp: str | None = None  # e.g. A03:2021 Injection
    suggested_fix: str
    confidence: float = 0.0  # set by Code Validation Agent
    validated: bool = False
    # system fields
    tool: str = "unknown"
    status: FindingStatus = FindingStatus.NEW
    references: list[str] = Field(default_factory=list)
    validation_note: str | None = None

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.rule_id or self.title, self.file_path, self.evidence)


def normalise_code(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def fingerprint(rule_id: str, file_path: str, evidence: str) -> str:
    raw = f"{rule_id}|{file_path.replace(chr(92), '/')}|{normalise_code(evidence)}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


class ScanRequest(BaseModel):
    repo: str = Field(description="Local path or git URL")
    ref: str = "HEAD"
    mode: str = "full"  # full | pr
    files: list[str] | None = None  # restrict scan (PR mode)
    pr: dict | None = None  # {owner, repo, number, head_sha}


class ValidationResult(BaseModel):
    approved: bool
    defects: list[str] = Field(default_factory=list)
    checks: list[str] = Field(default_factory=list)
    validator: str = "local"


class GateDecision(str, Enum):
    APPROVE = "APPROVE"
    APPROVE_WITH_WARNINGS = "APPROVE_WITH_WARNINGS"
    BLOCK = "BLOCK"


class GateResult(BaseModel):
    decision: GateDecision
    reasons: list[str] = Field(default_factory=list)
    blocking: list[str] = Field(default_factory=list)  # finding ids
    warnings: list[str] = Field(default_factory=list)
    counts: dict[str, int] = Field(default_factory=dict)
    overridden: bool = False

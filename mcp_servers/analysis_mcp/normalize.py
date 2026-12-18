"""Normalise raw analyser output into the shared Finding schema."""
from __future__ import annotations

import uuid

from common.logging_utils import mask_secret
from common.models import Finding
from mcp_servers.analysis_mcp.builtin_rules import RULES


def make_finding(**kw) -> Finding:
    kw.setdefault("id", f"tmp-{uuid.uuid4().hex[:8]}")
    kw["evidence"] = mask_secret(kw.get("evidence") or "")
    kw["start_line"] = max(1, int(kw["start_line"]))
    kw["end_line"] = max(kw["start_line"], int(kw.get("end_line") or kw["start_line"]))
    return Finding(**kw)


def from_builtin(raw: dict) -> Finding:
    cat, sev, title, cwe, owasp, expl, fix = RULES[raw["rule_id"]]
    extra = raw.get("extra")
    if extra:
        expl = f"{expl} ({extra})"
    return make_finding(tool="codeguardian-rules", rule_id=raw["rule_id"], category=cat, severity=sev, title=title,
                        file_path=raw["file_path"], start_line=raw["start_line"], end_line=raw["end_line"],
                        evidence=raw["evidence"], explanation=expl, cwe=cwe, owasp=owasp, suggested_fix=fix,
                        confidence=0.75)

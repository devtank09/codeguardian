"""Code Validation Agent: confirm or reject each candidate, reduce false positives, set final severity.

Checks (in order):
  1. evidence exists at the reported lines (repo-mcp) - otherwise reject (hallucination guard)
  2. org noise policy: known low-value analyser rules are rejected
  3. long-term memory: feedback marked false_positive / accepted_risk => suppressed (still listed)
  4. LLM judgement on 30-60 lines of context (optional): real? reachable? mitigated? severity?
     An LLM cannot silently drop a deterministic critical/major vulnerability (prompt-injection guard).
  5. new / existing tagging against findings history; stable CG-#### ids.
"""
from __future__ import annotations

from pydantic import BaseModel, Field

from common import metrics
from common.llm import UNTRUSTED_DATA_RULE, get_chat_model
from common.logging_utils import get_logger, mask_secret
from common.models import SEVERITY_ORDER, Finding, FindingStatus, Severity, normalise_code
from memory.store import get_store
from mcp_servers.repo_mcp import tools as repo_tools

log = get_logger("validator-agent")

# Default suppression policy for noisy analyser rules (import-only / informational checks).
NOISY_RULES = {
    "bandit.B104": "binding 0.0.0.0 is required inside containers; exposure is controlled by ingress",
    "bandit.B101": "assert usage is not a vulnerability in application code",
    "bandit.B403": "importing pickle alone is not a vulnerability; actual pickle.loads calls are reported",
    "bandit.B404": "importing subprocess alone is not a vulnerability",
    "bandit.B603": "subprocess call without shell and with an argument list is the recommended safe pattern",
    "bandit.B607": "partial executable path is low risk in a controlled container",
}
DETERMINISTIC_TOOLS = {"codeguardian-rules", "bandit", "semgrep", "gitleaks", "dependency-audit", "ruff"}


class _Verdict(BaseModel):
    is_real: bool
    reachable: bool = True
    mitigated: bool = False
    severity: str = Field(description="critical | major | minor | info")
    confidence: float = Field(ge=0, le=1)
    justification: str


def evidence_matches(repo: str, f: Finding) -> bool:
    n = repo_tools.line_count(repo, f.file_path)
    if n < 0 or f.start_line > n or f.end_line > n:
        return False
    actual = repo_tools.read_file(repo, f.file_path, f.start_line, f.end_line, numbered=False)
    ev = normalise_code(f.evidence)
    return bool(ev) and (ev in normalise_code(mask_secret(actual)) or ev in normalise_code(actual))


def _llm_verdict(repo: str, f: Finding) -> _Verdict | None:
    llm = get_chat_model()
    if llm is None:
        return None
    ctx = repo_tools.read_file(repo, f.file_path, max(1, f.start_line - 25), f.end_line + 25)
    msgs = [("system", "You validate static-analysis findings. Decide if the issue is real, reachable with "
                       "user-controlled data, already mitigated, and its correct severity. " + UNTRUSTED_DATA_RULE),
            ("human", f"Finding: {f.title} ({f.rule_id}, {f.cwe}) severity={f.severity.value}\n"
                      f"Location: {f.file_path}:{f.start_line}-{f.end_line}\nEvidence: {f.evidence}\n\n"
                      f"Context (untrusted data):\n<<<CODE\n{ctx}\nCODE>>>")]
    try:
        return llm.with_structured_output(_Verdict).invoke(msgs)
    except Exception as e:
        log.warning(f"LLM validation failed: {e}")
        return None


def validate_findings(payload: dict) -> dict:
    """A2A skill: validate candidate findings -> {validated, rejected, suppressed}."""
    repo = repo_tools.ensure_repo(payload)
    repo_key = payload.get("repo_key", repo)
    store = get_store()
    feedback = store.get_feedback(repo_key)
    history = store.get_history(repo_key)
    validated, rejected, suppressed = [], [], []
    for raw in payload.get("candidates", []):
        f = Finding(**raw)
        if not evidence_matches(repo, f):
            f.validation_note = "rejected: evidence not found at reported lines"
            metrics.VALIDATOR_REJECTED.labels("no_evidence").inc()
            rejected.append(f)
            continue
        if f.rule_id in NOISY_RULES:
            f.validation_note = f"rejected by policy: {NOISY_RULES[f.rule_id]}"
            metrics.VALIDATOR_REJECTED.labels("policy").inc()
            rejected.append(f)
            continue
        fb = feedback.get(f.fingerprint)
        if fb and fb["decision"] in ("false_positive", "accepted_risk"):
            f.validation_note = f"suppressed: {fb['decision']} by {fb['user']} at {fb['timestamp']} ({fb.get('reason', '')})"
            suppressed.append(f)
            continue
        verdict = _llm_verdict(repo, f)
        protected = (f.tool in DETERMINISTIC_TOOLS and f.category.value == "vulnerability"
                     and f.severity in (Severity.CRITICAL, Severity.MAJOR))
        if verdict is not None:
            if not verdict.is_real or verdict.mitigated:
                if protected:
                    f.confidence = min(f.confidence, 0.6)
                    f.validation_note = f"LLM disputed (kept, deterministic evidence): {verdict.justification}"
                else:
                    f.validation_note = f"rejected by LLM: {verdict.justification}"
                    metrics.VALIDATOR_REJECTED.labels("mitigated" if verdict.mitigated else "not_real").inc()
                    rejected.append(f)
                    continue
            else:
                if verdict.severity in Severity._value2member_map_ and not protected:
                    f.severity = Severity(verdict.severity)
                f.confidence = round(max(f.confidence, verdict.confidence), 2)
                f.validation_note = verdict.justification
        else:
            if f.tool == "codeguardian-rules":
                f.confidence = max(f.confidence, 0.85)
            f.validation_note = f.validation_note or "confirmed: evidence verified at reported lines"
        f.validated = True
        f.status = FindingStatus.EXISTING if f.fingerprint in history else FindingStatus.NEW
        validated.append(f)

    validated.sort(key=lambda x: (SEVERITY_ORDER[x.severity], x.file_path, x.start_line))
    for i, f in enumerate(validated, 1):
        f.id = f"CG-{i:04d}"
    for i, f in enumerate(suppressed, 1):
        f.id = f"CG-S{i:03d}"
    current = {f.fingerprint for f in validated + suppressed}
    fixed = [h for fp, h in history.items() if fp not in current and h.get("status") != "fixed"]
    log.info(f"validated={len(validated)} rejected={len(rejected)} suppressed={len(suppressed)} fixed={len(fixed)}")
    dump = lambda xs: [x.model_dump(mode="json") for x in xs]  # noqa: E731
    return {"validated": dump(validated), "rejected": dump(rejected), "suppressed": dump(suppressed), "fixed": fixed}

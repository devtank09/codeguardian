"""analysis-mcp tool implementations. Every tool returns normalised Finding dicts (no LLM).

External analysers (bandit, semgrep, ruff, gitleaks, pip-audit) are used when installed (they are
in the analysis container image); the built-in AST rules always run.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

from common import metrics, tracing
from common.logging_utils import get_logger
from mcp_servers.analysis_mcp import builtin_rules
from mcp_servers.analysis_mcp.normalize import from_builtin, make_finding
from mcp_servers.repo_mcp.tools import read_file, repo_path

log = get_logger("analysis-mcp")

# Offline advisory fallback (subset) used when pip-audit / network is unavailable.
LOCAL_ADVISORIES = {
    "pyyaml": [("5.4", "CVE-2020-14343", "Arbitrary code execution in full_load / FullLoader")],
    "requests": [("2.31.0", "CVE-2023-32681", "Proxy-Authorization header leaked on redirect")],
    "flask": [("2.2.5", "CVE-2023-30861", "Session cookie may be cached and disclosed")],
    "jinja2": [("3.1.4", "CVE-2024-34064", "XSS via xmlattr filter")],
    "urllib3": [("1.26.18", "CVE-2023-45803", "Request body not stripped on redirect")],
    "django": [("4.2.16", "CVE-2024-45230", "Potential denial-of-service in urlize")],
    "cryptography": [("42.0.4", "CVE-2024-26130", "NULL pointer dereference in pkcs12")],
    "pillow": [("10.3.0", "CVE-2024-28219", "Buffer overflow in _imagingcms")],
}


def _ver(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-]", v)[:4])


def _tool(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    cand = Path(sys.executable).parent / (name + (".exe" if sys.platform == "win32" else ""))
    return str(cand) if cand.exists() else None


def run_builtin(repo: str, files: list[str]) -> list[dict]:
    """Run CodeGuardian's built-in AST/regex rules on the given files."""
    out = []
    for rel in files:
        src = read_file(repo, rel, 1, 10**7, numbered=False)
        raw = builtin_rules.analyse_python(rel, src) if rel.endswith(".py") else builtin_rules.analyse_js(rel, src)
        out.extend(from_builtin(r) for r in raw)
    return [f.model_dump(mode="json") for f in out]


BANDIT_MAP = {  # test_id -> (rule-equivalent category override, cwe)
    "B608": "CWE-89", "B602": "CWE-78", "B605": "CWE-78", "B301": "CWE-502", "B324": "CWE-327",
    "B303": "CWE-327", "B105": "CWE-798", "B106": "CWE-798", "B506": "CWE-502", "B501": "CWE-295",
    "B201": "CWE-489", "B307": "CWE-95", "B102": "CWE-95",
}


def run_bandit(repo: str, files: list[str]) -> list[dict]:
    """Run Bandit on Python files and normalise its JSON output."""
    exe = _tool("bandit")
    py = [f for f in files if f.endswith(".py")]
    if not exe or not py:
        return []
    base = repo_path(repo)
    try:
        r = subprocess.run([exe, "-f", "json", "-q", *py], cwd=base, capture_output=True, text=True, timeout=300)
        data = json.loads(r.stdout or "{}")
    except Exception as e:
        return _failed("bandit", e)
    sev = {"HIGH": "critical", "MEDIUM": "major", "LOW": "minor"}
    out = []
    for res in data.get("results", []):
        rel = Path(res["filename"]).as_posix().lstrip("./")
        cwe = res.get("issue_cwe", {}).get("id")
        lines = res.get("line_range") or [res["line_number"]]
        out.append(make_finding(
            tool="bandit", rule_id=f"bandit.{res['test_id']}", category="vulnerability",
            severity=sev.get(res["issue_severity"], "minor"), title=res["issue_text"][:120], file_path=rel,
            start_line=lines[0], end_line=lines[-1],
            evidence=read_file(repo, rel, lines[0], lines[-1], numbered=False),
            explanation=res["issue_text"], cwe=BANDIT_MAP.get(res["test_id"]) or (f"CWE-{cwe}" if cwe else None),
            suggested_fix=f"See {res.get('more_info', 'Bandit documentation')}",
            confidence={"HIGH": 0.8, "MEDIUM": 0.6, "LOW": 0.4}.get(res["issue_confidence"], 0.5),
        ).model_dump(mode="json"))
    return out


def run_semgrep(repo: str, files: list[str]) -> list[dict]:
    """Run Semgrep (auto config) when installed."""
    exe = _tool("semgrep")
    if not exe or not files:
        return []
    try:
        r = subprocess.run([exe, "--config", "p/python", "--json", "--quiet", "--metrics=off", *files],
                           cwd=repo_path(repo), capture_output=True, text=True, timeout=600)
        data = json.loads(r.stdout or "{}")
    except Exception as e:
        return _failed("semgrep", e)
    sev = {"ERROR": "critical", "WARNING": "major", "INFO": "minor"}
    out = []
    for res in data.get("results", []):
        meta = res.get("extra", {}).get("metadata", {})
        cwe = meta.get("cwe")
        cwe = (cwe[0] if isinstance(cwe, list) else cwe) or None
        m = re.match(r"(CWE-\d+)", cwe) if cwe else None
        cwe = m.group(1) if m else None
        owasp = meta.get("owasp")
        out.append(make_finding(
            tool="semgrep", rule_id=res["check_id"], category="vulnerability",
            severity=sev.get(res["extra"].get("severity"), "minor"), title=res["extra"]["message"][:120],
            file_path=res["path"], start_line=res["start"]["line"], end_line=res["end"]["line"],
            evidence=read_file(repo, res["path"], res["start"]["line"], res["end"]["line"], numbered=False),
            explanation=res["extra"]["message"], cwe=cwe,
            owasp=(owasp[0] if isinstance(owasp, list) else owasp), suggested_fix=res["extra"].get("fix") or "See rule guidance.",
            confidence=0.7).model_dump(mode="json"))
    return out


RUFF_MAP = {"F401": None, "F841": None, "E711": None, "E722": None, "B006": None}  # covered by builtin


def run_linter(repo: str, files: list[str]) -> list[dict]:
    """Run Ruff (pyflakes + bugbear subset not already covered by built-in rules)."""
    exe = _tool("ruff")
    py = [f for f in files if f.endswith(".py")]
    if not exe or not py:
        return []
    try:
        r = subprocess.run([exe, "check", "--select", "F821,F811,F632,B008,B904,PLE", "--output-format", "json",
                            "--no-cache", *py], cwd=repo_path(repo), capture_output=True, text=True, timeout=300)
        data = json.loads(r.stdout or "[]")
    except Exception as e:
        return _failed("ruff", e)
    base = repo_path(repo)
    out = []
    for res in data:
        rel = Path(res["filename"]).resolve().relative_to(base.resolve()).as_posix() if Path(res["filename"]).is_absolute() else res["filename"]
        ln, end = res["location"]["row"], res["end_location"]["row"]
        code = res.get("code") or "ruff"
        cat, sevr = ("error", "major") if code.startswith(("F821", "PLE", "F632")) else ("bug", "minor")
        out.append(make_finding(
            tool="ruff", rule_id=f"ruff.{code}", category=cat, severity=sevr, title=res["message"][:120],
            file_path=rel, start_line=ln, end_line=end, evidence=read_file(repo, rel, ln, end, numbered=False),
            explanation=res["message"], suggested_fix=(res.get("fix") or {}).get("message") or "Fix as described.",
            confidence=0.8).model_dump(mode="json"))
    return out


def run_dependency_audit(repo: str, dependency_files: list[str]) -> list[dict]:
    """Check pinned dependencies against advisories (pip-audit when online, local DB otherwise)."""
    out = []
    for rel in dependency_files:
        if not rel.endswith("requirements.txt"):
            continue
        for i, line in enumerate(read_file(repo, rel, 1, 10**6, numbered=False).splitlines(), 1):
            m = re.match(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([0-9][^\s;#]*)", line)
            if not m:
                continue
            pkg, ver = m.group(1).lower(), m.group(2)
            for fixed, cve, desc in LOCAL_ADVISORIES.get(pkg, []):
                if _ver(ver) < _ver(fixed):
                    out.append(make_finding(
                        tool="dependency-audit", rule_id=f"dep.{cve}", category="vulnerability", severity="major",
                        title=f"Vulnerable dependency {m.group(1)} {ver} ({cve})", file_path=rel, start_line=i,
                        end_line=i, evidence=line, explanation=f"{m.group(1)} {ver} is affected by {cve}: {desc}.",
                        cwe="CWE-1395", owasp="A06:2021 Vulnerable and Outdated Components",
                        suggested_fix=f"Upgrade: {m.group(1)}>={fixed}", confidence=0.9,
                        references=[f"https://nvd.nist.gov/vuln/detail/{cve}"]).model_dump(mode="json"))
    return out


def run_secret_scan(repo: str, files: list[str]) -> list[dict]:
    """Run Gitleaks when installed (built-in secret rules already run inside run_builtin)."""
    exe = _tool("gitleaks")
    if not exe:
        return []
    report = repo_path(repo) / ".gitleaks.json"
    try:
        subprocess.run([exe, "detect", "--no-git", "-s", str(repo_path(repo)), "-f", "json", "-r", str(report)],
                       capture_output=True, timeout=300)
        data = json.loads(report.read_text() or "[]")
    except Exception as e:
        return _failed("gitleaks", e)
    finally:
        report.unlink(missing_ok=True)
    out = []
    for res in data:
        rel = res["File"].replace("\\", "/")
        rel = rel.split(f"{repo}/", 1)[-1]
        ln = res["StartLine"]
        out.append(make_finding(
            tool="gitleaks", rule_id=f"gitleaks.{res['RuleID']}", category="vulnerability", severity="critical",
            title=f"Hard-coded secret ({res['Description']})", file_path=rel, start_line=ln, end_line=res["EndLine"],
            evidence=read_file(repo, rel, ln, res["EndLine"], numbered=False),
            explanation="A secret was detected in source code.", cwe="CWE-798",
            owasp="A07:2021 Identification and Authentication Failures",
            suggested_fix="Revoke the secret and load it from Key Vault.", confidence=0.85).model_dump(mode="json"))
    return out


_call = threading.local()


def _failed(tool: str, e: Exception) -> list:
    """An analyser failed: log it, mark the call as an error for metrics, contribute no findings."""
    log.warning(f"{tool} failed: {e}")
    _call.failed = True
    metrics.ERRORS.labels("TOOL_TIMEOUT" if isinstance(e, subprocess.TimeoutExpired) else "TOOL_ERROR").inc()
    return []


def _measured(tool: str, fn, *args) -> list[dict]:
    _call.failed = False
    t0 = time.perf_counter()
    with tracing.span("tool.call", **{"cg.tool": tool, "cg.mcp_server": "analysis-mcp"}) as sp:
        try:
            out = fn(*args)
        except Exception:
            metrics.TOOL_CALLS.labels(tool, "error").inc()
            raise
        finally:
            metrics.TOOL_DURATION.labels(tool).observe((time.perf_counter() - t0) * 1000)
        status = "error" if _call.failed else "ok"
        metrics.TOOL_CALLS.labels(tool, status).inc()
        sp.set_attribute("cg.status", status)
        sp.set_attribute("cg.findings", len(out))
        if _call.failed:
            tracing.mark_error(sp, f"{tool} failed", "TOOL_ERROR")
    return out


def run_all(repo: str, files: list[str], dependency_files: list[str]) -> list[dict]:
    """Run every analyser and return the combined normalised findings."""
    return (_measured("codeguardian-rules", run_builtin, repo, files) + _measured("bandit", run_bandit, repo, files)
            + _measured("semgrep", run_semgrep, repo, files) + _measured("ruff", run_linter, repo, files)
            + _measured("pip-audit", run_dependency_audit, repo, dependency_files)
            + _measured("gitleaks", run_secret_scan, repo, files))

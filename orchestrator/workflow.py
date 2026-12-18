"""Agent invocation: A2A call when the agent's URL is configured, otherwise in-process call."""
from __future__ import annotations

from typing import Any

from common.a2a import call_agent
from common.config import get_settings

AGENTS = {
    "scanner": ("scanner_agent_url", "agents.scanner.agent", ("scan_files", "scan_diff")),
    "validator": ("validator_agent_url", "agents.validator.agent", ("validate_findings",)),
    "report": ("report_agent_url", "agents.report.agent", ("build_report", "render_report")),
    "report_validator": ("report_validator_agent_url", "agents.report_validator.agent", ("validate_report",)),
    "pr_gate": ("pr_gate_agent_url", "agents.pr_gate.agent", ("decide_pr", "publish_result")),
}


def invoke(agent: str, skill: str, payload: dict) -> Any:
    setting, module, skills = AGENTS[agent]
    if skill not in skills:
        raise ValueError(f"{agent} has no skill {skill}")
    url = getattr(get_settings(), setting)
    if url:
        return call_agent(url, skill, payload)
    import importlib

    return getattr(importlib.import_module(module), skill)(payload)

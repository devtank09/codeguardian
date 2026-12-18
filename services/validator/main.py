"""validator-agent A2A service."""
from agents.validator import agent
from common.a2a import build_agent_app

app = build_agent_app("validator-agent", "Confirms or rejects candidate findings and assigns final severity.",
                      {"validate_findings": agent.validate_findings})

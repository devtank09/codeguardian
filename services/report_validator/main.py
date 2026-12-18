"""report-validator-agent A2A service (local; can delegate to Foundry Agent Service)."""
from agents.report_validator import agent
from common.a2a import build_agent_app

app = build_agent_app("report-validator-agent", "Independently validates a report draft (evidence, paths, counts).",
                      {"validate_report": agent.validate_report})

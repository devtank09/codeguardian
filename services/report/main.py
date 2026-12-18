"""report-agent A2A service."""
from agents.report import agent
from common.a2a import build_agent_app

app = build_agent_app("report-agent", "Builds HTML / PDF / JSON scan reports from validated findings.",
                      {"build_report": agent.build_report, "render_report": agent.render_report})

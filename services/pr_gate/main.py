"""pr-gate-agent A2A service."""
from agents.pr_gate import agent
from common.a2a import build_agent_app

app = build_agent_app("pr-gate-agent", "Applies the deterministic PR gate policy and publishes results to GitHub.",
                      {"decide_pr": agent.decide_pr, "publish_result": agent.publish_result})

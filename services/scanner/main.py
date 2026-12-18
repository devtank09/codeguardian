"""scanner-agent A2A service."""
from agents.scanner import agent
from common.a2a import build_agent_app

app = build_agent_app("scanner-agent", "Finds vulnerabilities, bugs, smells and errors (static analysis + LLM + RAG).",
                      {"scan_files": agent.scan_files, "scan_diff": agent.scan_diff})

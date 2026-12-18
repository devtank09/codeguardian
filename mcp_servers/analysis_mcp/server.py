"""analysis-mcp: static-analysis tools over MCP; output is normalised Finding JSON."""
from common.mcp_compat import serve_tools
from mcp_servers.analysis_mcp import tools

TOOLS = [tools.run_builtin, tools.run_bandit, tools.run_semgrep, tools.run_dependency_audit,
         tools.run_secret_scan, tools.run_linter, tools.run_all]

if __name__ == "__main__":
    serve_tools("analysis-mcp", TOOLS, 8102)

"""report-mcp (optional): report storage tools over MCP."""
from common.mcp_compat import serve_tools
from mcp_servers.report_mcp import tools

if __name__ == "__main__":
    serve_tools("report-mcp", [tools.get_report, tools.list_reports], 8104)

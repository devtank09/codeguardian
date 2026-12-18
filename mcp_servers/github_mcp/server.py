"""github-mcp: GitHub PR tools over MCP streamable HTTP."""
from common.mcp_compat import serve_tools
from mcp_servers.github_mcp import tools

TOOLS = [tools.get_pr_files, tools.get_pr_diff, tools.create_check_run, tools.update_check_run,
         tools.submit_review, tools.post_comment]

if __name__ == "__main__":
    serve_tools("github-mcp", TOOLS, 8103)

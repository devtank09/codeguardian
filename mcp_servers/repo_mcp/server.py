"""repo-mcp: exposes sandboxed, read-only repository tools over MCP streamable HTTP."""
from common.mcp_compat import serve_tools
from mcp_servers.repo_mcp import tools

TOOLS = [tools.clone_repo, tools.list_files, tools.read_file, tools.search_code,
         tools.get_file_hash, tools.inventory, tools.line_count]

if __name__ == "__main__":
    serve_tools("repo-mcp", TOOLS, 8101)

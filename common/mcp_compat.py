"""MCP server compatibility: mcp>=2 (MCPServer) and mcp<2 (FastMCP)."""
from __future__ import annotations

import os
from typing import Callable


def serve_tools(name: str, tools: list[Callable], port: int) -> None:
    """Expose plain functions as MCP tools over streamable HTTP."""
    host = os.getenv("MCP_HOST", "0.0.0.0")
    port = int(os.getenv("MCP_PORT", port))
    try:
        from mcp.server.mcpserver import MCPServer

        server = MCPServer(name)
        for fn in tools:
            server.tool()(fn)
        server.run(transport="streamable-http", host=host, port=port)
    except ImportError:  # mcp 1.x
        from mcp.server.fastmcp import FastMCP

        server = FastMCP(name, host=host, port=port)
        for fn in tools:
            server.tool()(fn)
        server.run(transport="streamable-http")

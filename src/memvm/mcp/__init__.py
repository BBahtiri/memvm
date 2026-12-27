"""MCP 2025-11-25 JSON-RPC 2.0 stdio server package for MemVM."""

from memvm.mcp.server import (
    MCP_PROTOCOL_VERSION,
    MCP_SERVER_CAPABILITIES,
    MCP_SERVER_INFO,
    MCPStdioServer,
)

__all__ = [
    "MCP_PROTOCOL_VERSION",
    "MCP_SERVER_CAPABILITIES",
    "MCP_SERVER_INFO",
    "MCPStdioServer",
]

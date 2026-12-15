"""Tool calls that treat a JSON-RPC rejection as a refused tool result.

Transport failures still propagate. A server that says "unknown tool" is a
result the probe can score, not a dead target.
"""

from __future__ import annotations

from typing import Any

from mcp_abuse_harness.errors import RpcError
from mcp_abuse_harness.models import ToolResult
from mcp_abuse_harness.probes.registry import ToolCaller


def call_tool(session: ToolCaller, name: str, arguments: dict[str, Any]) -> ToolResult:
    try:
        result = session.call_tool(name, arguments)
    except RpcError as exc:
        return ToolResult(text=exc.rpc_message, is_error=True, meta={})
    if not isinstance(result, ToolResult):
        raise TypeError(f"{name} returned {type(result).__name__}, expected ToolResult")
    return result

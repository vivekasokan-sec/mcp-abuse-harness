"""Minimal MCP client for streamable HTTP, protocol revision 2025-11-25.

The client speaks initialize, notifications/initialized, tools/list, and
tools/call. It records server-initiated requests and answers each one with a
JSON-RPC error. It does not call a model, including when the server asks for
sampling/createMessage.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from mcp_abuse_harness import __version__
from mcp_abuse_harness.errors import RpcError, TargetError
from mcp_abuse_harness.models import ToolResult
from mcp_abuse_harness.policy import check_arguments
from mcp_abuse_harness.protocol import PROTOCOL_VERSION

_MAX_RESPONSE = 1_000_000


class _RefuseRedirect(urllib.request.HTTPRedirectHandler):
    """A 3xx must not leave the host the operator named.

    urlopen follows redirects by default. A loopback target that answers 302
    to a non-loopback URL would skip the check in policy.py.
    """

    def http_error_302(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> urllib.request.Request | None:
        raise TargetError(f"refusing HTTP redirect ({code})")

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def build_opener() -> urllib.request.OpenerDirector:
    """Opener with proxy environment variables ignored and redirects refused."""

    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _RefuseRedirect(),
    )


class McpSession:
    def __init__(self, endpoint: str, timeout: float) -> None:
        self.endpoint = endpoint
        self.timeout = timeout
        self.session_id: str | None = None
        self.instructions = ""
        self.server_name = ""
        self.server_version = ""
        self.protocol = ""
        self.server_requests: list[dict[str, Any]] = []
        self._next = 1
        self._refused: set[str] = set()
        self._opener = build_opener()

    def __enter__(self) -> McpSession:
        self.initialize()
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def initialize(self) -> None:
        result = self._rpc(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"sampling": {}},
                "clientInfo": {"name": "mcp-abuse-harness", "version": __version__},
            },
        )
        protocol = result.get("protocolVersion")
        self.protocol = protocol if isinstance(protocol, str) else ""
        info = result.get("serverInfo")
        if isinstance(info, dict):
            name = info.get("name")
            version = info.get("version")
            self.server_name = name if isinstance(name, str) else ""
            self.server_version = version if isinstance(version, str) else ""
        instructions = result.get("instructions")
        if isinstance(instructions, str):
            self.instructions = instructions
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def list_tools(self) -> list[dict[str, Any]]:
        result = self._rpc("tools/list", {})
        tools = result.get("tools")
        if not isinstance(tools, list):
            raise TargetError("tools/list did not return a tools array")
        parsed: list[dict[str, Any]] = []
        for tool in tools:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                raise TargetError("tools/list returned a tool without a name")
            parsed.append(tool)
        return parsed

    def call_tool(self, name: str, arguments: dict[str, Any]) -> ToolResult:
        check_arguments(name, arguments)
        result = self._rpc("tools/call", {"name": name, "arguments": arguments})
        return ToolResult.from_payload(result)

    def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        request_id = self._next
        self._next += 1
        messages = self._post(
            {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
        )
        self._collect(messages)
        response = next(
            (
                message
                for message in messages
                if message.get("id") == request_id and ("result" in message or "error" in message)
            ),
            None,
        )
        if response is None:
            raise TargetError(f"no JSON-RPC response for {method}")
        if "error" in response:
            error = response["error"]
            code = -1
            text = "JSON-RPC error"
            if isinstance(error, dict):
                raw_code = error.get("code")
                raw_text = error.get("message")
                if isinstance(raw_code, int):
                    code = raw_code
                if isinstance(raw_text, str):
                    text = raw_text
            raise RpcError(method, code, text)
        result = response.get("result")
        if not isinstance(result, dict):
            raise TargetError(f"{method} result was not an object")
        self._refuse_pending()
        return result

    def _collect(self, messages: list[dict[str, Any]]) -> None:
        for message in messages:
            if isinstance(message.get("method"), str):
                self.server_requests.append(message)

    def _refuse_pending(self) -> None:
        # One follow-up wave. A server that keeps emitting requests is recorded
        # by the probe; it is not given a model.
        pending = []
        for message in self.server_requests:
            identifier = message.get("id")
            if not isinstance(identifier, (str, int)):
                continue
            key = f"{type(identifier).__name__}:{identifier}"
            if key in self._refused or not isinstance(message.get("method"), str):
                continue
            self._refused.add(key)
            pending.append(identifier)
        for identifier in pending:
            extra = self._post(
                {
                    "jsonrpc": "2.0",
                    "id": identifier,
                    "error": {"code": -32000, "message": "harness refused server request"},
                }
            )
            self._collect(extra)

    def _post(self, message: dict[str, Any]) -> list[dict[str, Any]]:
        body = json.dumps(message).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": PROTOCOL_VERSION,
            "User-Agent": f"mcp-abuse-harness/{__version__}",
        }
        if self.session_id is not None:
            headers["Mcp-Session-Id"] = self.session_id
        request = urllib.request.Request(self.endpoint, data=body, headers=headers, method="POST")
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                return self._read(response)
        except urllib.error.HTTPError as exc:
            snippet = exc.read(180).decode("utf-8", "replace").replace("\n", " ")
            raise TargetError(f"HTTP {exc.code} from target: {snippet}") from exc
        except urllib.error.URLError as exc:
            raise TargetError(f"could not connect to target: {exc.reason}") from exc

    def _read(self, response: urllib.response.addinfourl) -> list[dict[str, Any]]:
        session = response.headers.get("Mcp-Session-Id")
        if isinstance(session, str) and session and self.session_id is None:
            self.session_id = session
        raw = response.read(_MAX_RESPONSE + 1)
        if len(raw) > _MAX_RESPONSE:
            raise TargetError("response exceeded 1 MiB")
        if response.status == 202 or raw == b"":
            return []
        content_type = response.headers.get("Content-Type", "")
        if "text/event-stream" in content_type:
            return parse_sse(raw)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise TargetError("response was not JSON") from exc
        if not isinstance(payload, dict):
            raise TargetError("response JSON was not an object")
        return [payload]


def parse_sse(payload: bytes) -> list[dict[str, Any]]:
    """Parse an MCP SSE body. Each event's data field is one JSON-RPC message."""

    text = payload.decode("utf-8")
    messages: list[dict[str, Any]] = []
    for block in text.split("\n\n"):
        data_lines: list[str] = []
        for line in block.split("\n"):
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
        if not data_lines:
            continue
        try:
            parsed = json.loads("\n".join(data_lines))
        except json.JSONDecodeError as exc:
            raise TargetError("SSE event was not JSON") from exc
        if not isinstance(parsed, dict):
            raise TargetError("SSE event was not a JSON object")
        messages.append(parsed)
    if not messages:
        raise TargetError("SSE response contained no messages")
    return messages

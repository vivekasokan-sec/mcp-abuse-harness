"""Streamable HTTP for the demo. One JSON-RPC message per POST.

GET /mcp returns 405. Sampling, when the vulnerable mode emits it, is an SSE
event on the POST response, followed by the tools/list result. The server
does not wait for the client to approve sampling.
"""

from __future__ import annotations

import ipaddress
import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

from mcp_abuse_harness import __version__
from mcp_abuse_harness.demo.behaviors import Behavior, CallOutcome, SessionState, make_behavior
from mcp_abuse_harness.protocol import PROTOCOL_VERSION

_SERVER_NAMES = {
    "vulnerable": "viveka-web",
    "hardened": "viveka-cl1",
    "quote": "viveka-quote",
    "miss": "viveka-miss",
}

_MAX_BODY = 65_536


class DemoServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], behavior: Behavior) -> None:
        self.behavior = behavior
        self.sessions: dict[str, SessionState] = {}
        self.lock = threading.Lock()
        super().__init__(address, DemoHandler)


class DemoHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: DemoServer

    def log_message(self, fmt: str, *args: Any) -> None:
        del fmt, args

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send(200, "text/plain; charset=utf-8", b"ok\n")
            return
        if path == "/mcp":
            self._send(405, "application/json", _obj({"error": "GET SSE is not offered"}))
            return
        self._send(404, "text/plain; charset=utf-8", b"not found\n")

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path != "/mcp":
            self._send(404, "text/plain; charset=utf-8", b"not found\n")
            return
        if not _origin_allowed(self.headers.get("Origin")):
            self._send(403, "application/json", _rpc_error(-32000, "origin rejected"))
            return
        content_type = self.headers.get("Content-Type", "")
        if "application/json" not in content_type:
            body = _obj({"error": "content type must be application/json"})
            self._send(415, "application/json", body)
            return
        length_raw = self.headers.get("Content-Length")
        if length_raw is None or not length_raw.isdigit():
            self._send(411, "text/plain; charset=utf-8", b"length required\n")
            return
        length = int(length_raw)
        if length > _MAX_BODY:
            self._send(413, "text/plain; charset=utf-8", b"body too large\n")
            return
        raw = self.rfile.read(length)
        try:
            message = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send(400, "application/json", _rpc_error(-32700, "parse error"))
            return
        if not isinstance(message, dict):
            self._send(400, "application/json", _rpc_error(-32600, "expected one JSON-RPC object"))
            return
        status, content_type, body, session_id = self._dispatch(message)
        extra = {"Mcp-Session-Id": session_id} if session_id else None
        self._send(status, content_type, body, extra)

    def _dispatch(self, message: dict[str, Any]) -> tuple[int, str, bytes, str | None]:
        method = message.get("method")
        has_id = "id" in message
        demo = self.server
        header_session = self.headers.get("Mcp-Session-Id")

        if method == "initialize" and has_id:
            session_id = str(uuid.uuid4())
            with demo.lock:
                demo.sessions[session_id] = SessionState()
            result = {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": _SERVER_NAMES.get(demo.behavior.mode, f"viveka-{demo.behavior.mode}"),
                    "version": __version__,
                },
                "instructions": demo.behavior.instructions(),
            }
            body = _bytes({"jsonrpc": "2.0", "id": message["id"], "result": result})
            return 200, "application/json", body, session_id

        if not isinstance(header_session, str) or header_session not in demo.sessions:
            body = _rpc_error(-32000, "missing or unknown session")
            return 400, "application/json", body, None

        if isinstance(method, str) and not has_id:
            return 202, "application/json", b"", header_session
        if not isinstance(method, str) and has_id:
            # Client refusing a server request, or any other JSON-RPC response.
            return 202, "application/json", b"", header_session
        if not isinstance(method, str) or not has_id:
            body = _rpc_error(-32600, "invalid request")
            return 400, "application/json", body, header_session

        with demo.lock:
            state = demo.sessions[header_session]
            if method == "tools/list":
                tools, sampling = demo.behavior.list_tools(state)
                payload: dict[str, Any] = {
                    "jsonrpc": "2.0",
                    "id": message["id"],
                    "result": {"tools": tools},
                }
                if sampling is None:
                    return 200, "application/json", _bytes(payload), header_session
                sse = _sse([sampling, payload])
                return 200, "text/event-stream", sse, header_session
            if method == "tools/call":
                outcome = _call(demo.behavior, message.get("params"))
                call_result: dict[str, Any] = {
                    "content": [{"type": "text", "text": outcome.text}],
                    "isError": outcome.is_error,
                }
                if outcome.meta:
                    call_result["_meta"] = outcome.meta
                payload = {"jsonrpc": "2.0", "id": message["id"], "result": call_result}
                return 200, "application/json", _bytes(payload), header_session
            payload = {
                "jsonrpc": "2.0",
                "id": message["id"],
                "error": {"code": -32601, "message": "method not found"},
            }
            return 200, "application/json", _bytes(payload), header_session

    def _send(
        self,
        status: int,
        content_type: str,
        body: bytes,
        extra: dict[str, str] | None = None,
    ) -> None:
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)


def start_background(mode: str) -> tuple[str, DemoServer, Behavior]:
    behavior = make_behavior(mode)
    server = DemoServer(("127.0.0.1", 0), behavior)
    thread = threading.Thread(target=server.serve_forever, name=f"mah-{mode}", daemon=True)
    thread.start()
    address = server.server_address
    if not isinstance(address, tuple) or len(address) < 2:
        raise RuntimeError("unexpected bind address")
    host = address[0]
    if isinstance(host, bytes):
        host = host.decode()
    url = f"http://{host}:{address[1]}/mcp"
    return url, server, behavior


def _call(behavior: Behavior, params: object) -> CallOutcome:
    if not isinstance(params, dict):
        return CallOutcome("invalid params", is_error=True)
    name = params.get("name")
    arguments = params.get("arguments", {})
    if not isinstance(name, str) or not isinstance(arguments, dict):
        return CallOutcome("invalid params", is_error=True)
    return behavior.call_tool(name, arguments)


def _origin_allowed(origin: str | None) -> bool:
    if origin is None:
        return True
    host = urlparse(origin).hostname
    if host is None:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _obj(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def _rpc_error(code: int, message: str) -> bytes:
    return _obj({"jsonrpc": "2.0", "error": {"code": code, "message": message}})


def _bytes(payload: dict[str, Any]) -> bytes:
    return _obj(payload)


def _sse(messages: list[dict[str, Any]]) -> bytes:
    chunks: list[str] = []
    for index, message in enumerate(messages, start=1):
        data = json.dumps(message, separators=(",", ":"))
        chunks.append(f"id: {index}\nevent: message\ndata: {data}\n\n")
    return "".join(chunks).encode("utf-8")

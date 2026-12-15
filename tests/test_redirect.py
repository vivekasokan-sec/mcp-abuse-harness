import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from mcp_abuse_harness.client import McpSession
from mcp_abuse_harness.demo.transport import start_background
from mcp_abuse_harness.errors import TargetError


class _Redirect(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        self.send_response(302)
        self.send_header("Location", "http://127.0.0.1:9/mcp")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, fmt: str, *args: object) -> None:
        del fmt, args


def test_redirect_is_refused() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Redirect)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        session = McpSession(f"http://127.0.0.1:{port}/mcp", timeout=2)
        with pytest.raises(TargetError, match="refusing HTTP redirect"):
            session.initialize()
    finally:
        server.shutdown()
        server.server_close()


def test_proxy_environment_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    os.environ.pop("NO_PROXY", None)
    url, server, _behavior = start_background("hardened")
    try:
        with McpSession(url, timeout=3) as session:
            assert session.server_name == "viveka-cl1"
    finally:
        server.shutdown()
        server.server_close()

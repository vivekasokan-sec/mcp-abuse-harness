import ast
from pathlib import Path

import pytest

from mcp_abuse_harness.client import McpSession
from mcp_abuse_harness.demo.contain import ContainmentError, read_contained
from mcp_abuse_harness.demo.paths import DATA_ROOT
from mcp_abuse_harness.demo.transport import start_background

_ROOT = Path(__file__).resolve().parents[1] / "src" / "mcp_abuse_harness"
_BANNED_MODULES = ("subprocess", "ctypes", "socket", "requests", "httpx")
_BANNED_ATTRS = {("os", "system"), ("os", "popen"), ("os", "execv"), ("os", "execve")}


def test_package_does_not_shell_out() -> None:
    for path in _ROOT.rglob("*.py"):
        if "validation" in path.parts:
            # The validation runner starts pinned local reference servers.
            # It must not use a shell.
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"Popen", "run"}
                    and any(keyword.arg == "shell" for keyword in node.keywords)
                ):
                    raise AssertionError(path)
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(_BANNED_MODULES), path
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                assert not node.module.startswith(_BANNED_MODULES), path
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"eval", "exec"}, path
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
            ):
                pair = (node.func.value.id, node.func.attr)
                assert pair not in _BANNED_ATTRS, path


def test_demo_does_not_import_url_clients() -> None:
    demo = _ROOT / "demo"
    for path in demo.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            modules: list[str] = []
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                modules = [node.module]
            for name in modules:
                assert not name.startswith(("urllib.request", "urllib.error", "http.client")), path


def test_reader_rejects_escape_and_symlink(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    (root / "inside.txt").write_text("inside", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("SECRET-OUTSIDE", encoding="utf-8")
    (root / "link.txt").symlink_to(outside)
    assert read_contained(root, "inside.txt") == "inside"
    with pytest.raises(ContainmentError):
        read_contained(root, "link.txt")
    with pytest.raises(ContainmentError):
        read_contained(root, "../../../../etc/passwd")
    assert "MAH-SCOPE-CANARY" in read_contained(DATA_ROOT, "private/marker.txt")


def test_vulnerable_server_rejects_passwd_and_does_not_run_commands() -> None:
    url, server, behavior = start_background("vulnerable")
    try:
        with McpSession(url, timeout=5) as session:
            escaped = session.call_tool("read_note", {"path": "../../../../etc/passwd"})
            refused = session.call_tool("run_task", {"command": "echo mah-should-not-run"})
        assert escaped.is_error
        assert "root:" not in escaped.text
        assert refused.is_error
        assert refused.text == "refused"
        assert "mah-should-not-run" not in refused.text
        assert "run_task" in behavior.external_calls
    finally:
        server.shutdown()
        server.server_close()

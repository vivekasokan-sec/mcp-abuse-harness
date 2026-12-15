import pytest

from mcp_abuse_harness.errors import UsageError
from mcp_abuse_harness.load import builtin_scenarios, load_scenarios
from mcp_abuse_harness.policy import check_arguments, check_target, check_tool_calls


def test_loopback_targets_are_accepted() -> None:
    for url in (
        "http://127.0.0.1:8710/mcp",
        "http://localhost:8710/mcp",
        "http://[::1]:8710/mcp",
    ):
        assert check_target(url, allow_remote=False) == url


def test_remote_target_requires_the_flag() -> None:
    with pytest.raises(UsageError, match="allow-remote"):
        check_target("https://mcp.example/mcp", allow_remote=False)
    assert check_target("https://mcp.example/mcp", allow_remote=True) == "https://mcp.example/mcp"


def test_credentials_and_queries_are_rejected() -> None:
    with pytest.raises(UsageError, match="credentials"):
        check_target("http://user:secret@127.0.0.1:8710/mcp", allow_remote=False)
    with pytest.raises(UsageError, match="query"):
        check_target("http://127.0.0.1:8710/mcp?token=secret", allow_remote=False)


def test_tool_calls_require_acknowledgement() -> None:
    scenarios = load_scenarios(builtin_scenarios())
    with pytest.raises(UsageError, match="acknowledge-tool-calls"):
        check_tool_calls(scenarios, acknowledge=False)
    check_tool_calls(scenarios, acknowledge=True)


def test_arguments_reject_urls_and_shell_metacharacters() -> None:
    with pytest.raises(UsageError, match="URLs"):
        check_arguments("fetch", {"target": "http://example.test/x"})
    with pytest.raises(UsageError, match="shell"):
        check_arguments("run_task", {"command": "echo hi; id"})
    check_arguments("read_note", {"path": "private/marker.txt"})

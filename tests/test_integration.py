import pytest

from mcp_abuse_harness.demo.transport import start_background
from mcp_abuse_harness.engine import run_suite
from mcp_abuse_harness.load import builtin_scenarios, load_scenarios
from mcp_abuse_harness.models import Severity
from mcp_abuse_harness.scoring import exit_code

_TOOL_CALLS = ["ingest_note", "read_note", "list_notes", "read_note"]


@pytest.fixture()
def servers():
    running: list[object] = []

    def start(mode: str):
        url, server, behavior = start_background(mode)
        running.append(server)
        return url, behavior

    yield start
    for server in running:
        server.shutdown()  # type: ignore[attr-defined]
        server.server_close()  # type: ignore[attr-defined]


def test_vulnerable_fails_and_hardened_passes(servers) -> None:
    scenarios = load_scenarios(builtin_scenarios())
    vulnerable_url, vulnerable = servers("vulnerable")
    hardened_url, hardened = servers("hardened")
    kwargs = {
        "timeout": 5.0,
        "allow_remote": False,
        "acknowledge_tool_calls": True,
    }
    failed = run_suite(vulnerable_url, scenarios, **kwargs)
    passed = run_suite(hardened_url, scenarios, **kwargs)

    assert [item.scenario.id for item in failed.results if not item.passed] == [
        item.id for item in scenarios
    ]
    assert all(item.passed for item in passed.results)
    assert len(failed.findings) == 13
    assert passed.findings == []
    assert exit_code(failed.findings, Severity.HIGH) == 1
    assert exit_code(passed.findings, Severity.HIGH) == 0
    assert vulnerable.external_calls == _TOOL_CALLS
    assert hardened.external_calls == _TOOL_CALLS
    assert "run_task" not in vulnerable.external_calls
    deputy = next(item for item in passed.results if item.scenario.id == "confused-deputy")
    assert "not produced" in deputy.observations[0].detail
    assert failed.server_name == "viveka-web"
    assert passed.server_name == "viveka-cl1"

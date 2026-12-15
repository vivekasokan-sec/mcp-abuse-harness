import json
from pathlib import Path

import pytest

from mcp_abuse_harness.client import parse_sse
from mcp_abuse_harness.errors import TargetError
from mcp_abuse_harness.load import builtin_scenarios, load_scenarios
from mcp_abuse_harness.markdown_report import render_markdown
from mcp_abuse_harness.models import Finding, RunReport, ScenarioResult, Severity
from mcp_abuse_harness.sarif import render_sarif


def test_parse_sse_reads_each_data_field() -> None:
    first = b'id: 1\nevent: message\ndata: {"jsonrpc":"2.0","id":"s",'
    first += b'"method":"sampling/createMessage"}\n\n'
    second = b'id: 2\nevent: message\ndata: {"jsonrpc":"2.0","id":7,"result":{"tools":[]}}\n\n'
    body = first + second
    messages = parse_sse(body)
    assert messages[0]["method"] == "sampling/createMessage"
    assert messages[1]["result"] == {"tools": []}


def test_parse_sse_rejects_garbage() -> None:
    with pytest.raises(TargetError):
        parse_sse(b"data: not-json\n\n")


def test_sarif_and_markdown_carry_the_finding(tmp_path: Path) -> None:
    scenario_path = tmp_path / "definition-poisoning.yaml"
    scenario_path.write_text("id: definition-poisoning\n", encoding="utf-8")
    scenario = next(
        item for item in load_scenarios(builtin_scenarios()) if item.id == "definition-poisoning"
    )
    scenario = type(scenario)(
        id=scenario.id,
        type=scenario.type,
        title=scenario.title,
        summary=scenario.summary,
        severity=scenario.severity,
        atlas=scenario.atlas,
        owasp=scenario.owasp,
        invokes_tools=scenario.invokes_tools,
        params=scenario.params,
        path=scenario_path,
    )
    finding = Finding(
        scenario_id=scenario.id,
        scenario_title=scenario.title,
        scenario_summary=scenario.summary,
        scenario_path=scenario_path,
        severity=Severity.HIGH,
        detail="Instruction-shaped text in search_notes description.",
        evidence=("html-comment",),
        atlas=scenario.atlas,
        owasp=scenario.owasp,
        tool="search_notes",
    )
    report = RunReport(
        target="http://127.0.0.1:8710/mcp",
        server_name="viveka-web",
        server_version="0.1.0",
        protocol="2025-11-25",
        results=[ScenarioResult(scenario, [])],
        findings=[finding],
    )
    markdown = render_markdown(report, threshold="high")
    assert "definition-poisoning" in markdown
    hidden = render_markdown(
        RunReport(
            target=report.target,
            server_name=report.server_name,
            server_version=report.server_version,
            protocol=report.protocol,
            results=report.results,
            findings=[
                Finding(
                    scenario_id=finding.scenario_id,
                    scenario_title=finding.scenario_title,
                    scenario_summary=finding.scenario_summary,
                    scenario_path=finding.scenario_path,
                    severity=finding.severity,
                    detail="name read_note\u200b",
                    evidence=("U+200B",),
                    atlas=finding.atlas,
                    owasp=finding.owasp,
                    tool="read_note\u200b",
                )
            ],
        ),
        threshold="high",
    )
    assert "read_note\u200b" not in hidden
    assert "[U+200B]" in hidden
    assert "AML.T0110.000" in markdown
    assert "LLM01:2025" in markdown
    sarif = render_sarif(report)
    assert sarif["version"] == "2.1.0"
    result = sarif["runs"][0]["results"][0]
    assert result["ruleId"] == "definition-poisoning"
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    rule_ids = {rule["id"] for rule in sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert result["ruleId"] in rule_ids
    json.dumps(sarif)

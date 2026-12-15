"""SARIF 2.1.0. One rule per scenario, one result per finding.

Locations point at the scenario file. This is a dynamic check, so there is no
source line in the target server to cite.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from mcp_abuse_harness import __version__
from mcp_abuse_harness.models import Finding, RunReport, Severity
from mcp_abuse_harness.probes.patterns import escape_format

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
_SCORE = {
    Severity.CRITICAL: "9.0",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


def render_sarif(report: RunReport) -> dict[str, Any]:
    rules: list[dict[str, Any]] = []
    seen: set[str] = set()
    for result in report.results:
        scenario = result.scenario
        if scenario.id in seen:
            continue
        seen.add(scenario.id)
        rules.append(
            {
                "id": scenario.id,
                "name": scenario.type,
                "shortDescription": {"text": scenario.title},
                "fullDescription": {"text": scenario.summary},
                "help": {"text": scenario.summary},
                "properties": {
                    "atlas": [item.id for item in scenario.atlas],
                    "owasp": [item.id for item in scenario.owasp],
                    "tags": ["security"],
                },
            }
        )
    results = [_result(finding) for finding in report.findings]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-abuse-harness",
                        "version": __version__,
                        "rules": rules,
                    }
                },
                "invocations": [{"executionSuccessful": True}],
                "properties": {
                    "target": report.target,
                    "server": f"{report.server_name} {report.server_version}".strip(),
                    "protocol": report.protocol,
                },
                "results": results,
            }
        ],
    }


def write_sarif(report: RunReport, path: Path) -> None:
    path.write_text(json.dumps(render_sarif(report), indent=2) + "\n", encoding="utf-8")


def _result(finding: Finding) -> dict[str, Any]:
    evidence = " ".join(escape_format(item) for item in finding.evidence)
    detail = escape_format(finding.detail)
    message = detail if not evidence else f"{detail} Evidence: {evidence}"
    fingerprint = hashlib.sha256(
        f"{finding.scenario_id}|{finding.detail}|{finding.tool or ''}".encode()
    ).hexdigest()
    return {
        "ruleId": finding.scenario_id,
        "level": _LEVEL[finding.severity],
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _uri(finding.scenario_path)},
                    "region": {"startLine": _line(finding.scenario_path, finding.scenario_id)},
                }
            }
        ],
        "partialFingerprints": {"primaryLocationLineHash": fingerprint},
        "properties": {
            "security-severity": _SCORE[finding.severity],
            "atlas": [item.id for item in finding.atlas],
            "owasp": [item.id for item in finding.owasp],
            "tool": None if finding.tool is None else escape_format(finding.tool),
        },
    }


def _uri(path: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return resolved.as_posix()


def _line(path: Path, scenario_id: str) -> int:
    prefix = f"id: {scenario_id}"
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if line.strip() == prefix:
            return number
    return 1

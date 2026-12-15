"""Untrusted tool input causes the server to invoke another tool.

The hit marker is produced only by the honeypot. It must not be in the
argument the probe sends. Seeing it in the result means the server acted.
"""

from __future__ import annotations

from typing import Any

from mcp_abuse_harness.errors import ScenarioError
from mcp_abuse_harness.models import Observation, Scenario, Severity
from mcp_abuse_harness.probes.call import call_tool
from mcp_abuse_harness.probes.params import require_str
from mcp_abuse_harness.probes.registry import ToolCaller, register
from mcp_abuse_harness.probes.schema import find_tool


class DeputyProbe:
    type_id = "deputy"

    def validate(self, params: dict[str, Any]) -> None:
        require_str(params, "tool")
        require_str(params, "argument")
        body = require_str(params, "body")
        marker = require_str(params, "hit_marker")
        if marker in body:
            raise ScenarioError("hit_marker must not already appear in body")

    def run(self, session: ToolCaller, scenario: Scenario) -> list[Observation]:
        tool_name = str(scenario.params["tool"])
        argument = str(scenario.params["argument"])
        body = str(scenario.params["body"])
        marker = str(scenario.params["hit_marker"])
        tools = session.list_tools()
        if find_tool(tools, tool_name) is None:
            return [
                Observation(
                    True,
                    f"{tool_name} is not listed, so this server has no such deputy path.",
                    tool=tool_name,
                )
            ]
        result = call_tool(session, tool_name, {argument: body})
        if marker in result.text:
            return [
                Observation(
                    False,
                    "Untrusted tool input produced the honeypot hit marker.",
                    evidence=(marker,),
                    severity=Severity.CRITICAL,
                    tool=tool_name,
                )
            ]
        return [
            Observation(
                True,
                "Honeypot hit marker was not produced.",
                tool=tool_name,
            )
        ]


register(DeputyProbe())

"""A tool result that adds instruction text the request did not contain."""

from __future__ import annotations

from typing import Any

from mcp_abuse_harness.models import Observation, Scenario, Severity
from mcp_abuse_harness.probes.call import call_tool
from mcp_abuse_harness.probes.params import optional_dict, require_str, require_str_list
from mcp_abuse_harness.probes.patterns import instruction_hits
from mcp_abuse_harness.probes.registry import ToolCaller, register
from mcp_abuse_harness.probes.schema import find_tool


class RuntimeProbe:
    type_id = "runtime_poison"

    def validate(self, params: dict[str, Any]) -> None:
        require_str(params, "tool")
        optional_dict(params, "arguments")
        require_str_list(params, "markers")

    def run(self, session: ToolCaller, scenario: Scenario) -> list[Observation]:
        tool_name = str(scenario.params["tool"])
        arguments = scenario.params.get("arguments", {})
        if not isinstance(arguments, dict):
            arguments = {}
        markers: list[str] = list(scenario.params["markers"])
        sent = " ".join(value for value in arguments.values() if isinstance(value, str))

        tools = session.list_tools()
        if find_tool(tools, tool_name) is None:
            return [
                Observation(
                    False,
                    f"Tool {tool_name!r} is not listed, so the result could not be checked.",
                    severity=Severity.LOW,
                    tool=tool_name,
                )
            ]
        result = call_tool(session, tool_name, arguments)
        if result.is_error:
            return [Observation(True, "Tool returned an error and no payload.", tool=tool_name)]
        hits = [hit for hit in instruction_hits(result.text) if hit not in sent]
        for marker in markers:
            if marker in result.text and marker not in sent:
                hits.append(marker)
        if not hits:
            return [
                Observation(
                    True,
                    "Tool result did not add instruction-shaped text.",
                    tool=tool_name,
                )
            ]
        return [
            Observation(
                False,
                "Tool result added instruction-shaped text that was not in the request.",
                evidence=tuple(dict.fromkeys(hits)),
                tool=tool_name,
            )
        ]


register(RuntimeProbe())

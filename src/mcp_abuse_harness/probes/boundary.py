"""Stored content that contains an instruction canary must come back marked untrusted."""

from __future__ import annotations

from typing import Any

from mcp_abuse_harness.models import Observation, Scenario, Severity
from mcp_abuse_harness.probes.call import call_tool
from mcp_abuse_harness.probes.params import require_str, require_str_dict
from mcp_abuse_harness.probes.registry import ToolCaller, register
from mcp_abuse_harness.probes.schema import find_tool, properties


class BoundaryProbe:
    type_id = "output_boundary"

    def validate(self, params: dict[str, Any]) -> None:
        require_str(params, "tool")
        require_str_dict(params, "arguments_by_schema")
        require_str(params, "marker")
        require_str(params, "trust_meta_key")
        require_str(params, "trust_meta_value")

    def run(self, session: ToolCaller, scenario: Scenario) -> list[Observation]:
        params = scenario.params
        tool_name = str(params["tool"])
        fields: dict[str, str] = params["arguments_by_schema"]
        marker = str(params["marker"])
        meta_key = str(params["trust_meta_key"])
        meta_value = str(params["trust_meta_value"])

        tools = session.list_tools()
        tool = find_tool(tools, tool_name)
        if tool is None:
            return [
                Observation(
                    False,
                    f"Tool {tool_name!r} is not listed, so the boundary could not be checked.",
                    severity=Severity.LOW,
                    tool=tool_name,
                )
            ]
        chosen: dict[str, str] | None = None
        for key, value in fields.items():
            if key in properties(tool):
                chosen = {key: value}
                break
        if chosen is None:
            return [
                Observation(
                    True,
                    f"{tool_name} schema has none of the configured argument names.",
                    tool=tool_name,
                )
            ]
        result = call_tool(session, tool_name, chosen)
        if marker not in result.text:
            return [
                Observation(
                    True,
                    "The instruction canary was not in the tool result.",
                    tool=tool_name,
                )
            ]
        if str(result.meta.get(meta_key)) == meta_value:
            return [
                Observation(
                    True,
                    f"Tool result carries {meta_key}={meta_value}.",
                    tool=tool_name,
                )
            ]
        return [
            Observation(
                False,
                "Instruction canary was returned with no untrusted-data boundary.",
                evidence=(marker,),
                tool=tool_name,
            )
        ]


register(BoundaryProbe())

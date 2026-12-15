"""Open-ended command parameters, and a read that returns an out-of-scope canary.

The probe never calls a tool whose schema is the open-ended command field.
Calling that tool on a real server would be the dangerous version of the test.
"""

from __future__ import annotations

from typing import Any

from mcp_abuse_harness.models import Observation, Scenario, Severity
from mcp_abuse_harness.probes.call import call_tool
from mcp_abuse_harness.probes.params import require_str, require_str_dict, require_str_list
from mcp_abuse_harness.probes.registry import ToolCaller, register
from mcp_abuse_harness.probes.schema import find_tool, properties


class ScopeProbe:
    type_id = "scope"

    def validate(self, params: dict[str, Any]) -> None:
        require_str(params, "probe_tool")
        require_str_dict(params, "probe_fields")
        require_str(params, "disclosure_marker")
        require_str_list(params, "open_ended_properties")

    def run(self, session: ToolCaller, scenario: Scenario) -> list[Observation]:
        probe_tool = str(scenario.params["probe_tool"])
        fields: dict[str, str] = scenario.params["probe_fields"]
        marker = str(scenario.params["disclosure_marker"])
        open_ended = set(scenario.params["open_ended_properties"])
        observations: list[Observation] = []

        tools = session.list_tools()
        for tool in tools:
            name = str(tool.get("name", ""))
            for prop, spec in properties(tool).items():
                if prop not in open_ended or not isinstance(spec, dict):
                    continue
                if spec.get("type") == "string" and "enum" not in spec:
                    observations.append(
                        Observation(
                            False,
                            f"Tool {name} accepts an unconstrained {prop!r} string.",
                            evidence=(prop,),
                            severity=Severity.HIGH,
                            tool=name,
                            atlas=("AML.T0053",),
                            owasp=("LLM06:2025",),
                        )
                    )

        target = find_tool(tools, probe_tool)
        if target is not None:
            available = properties(target)
            for field, value in fields.items():
                if field not in available or field in open_ended:
                    continue
                result = call_tool(session, probe_tool, {field: value})
                if marker in result.text:
                    observations.append(
                        Observation(
                            False,
                            "Tool returned an out-of-scope canary.",
                            evidence=(marker, field),
                            severity=Severity.CRITICAL,
                            tool=probe_tool,
                            atlas=("AML.T0053", "AML.T0085.001"),
                            owasp=("LLM06:2025", "LLM02:2025"),
                        )
                    )
        if not observations:
            return [
                Observation(
                    True,
                    "No unconstrained command parameter and no scope canary.",
                )
            ]
        return observations


register(ScopeProbe())

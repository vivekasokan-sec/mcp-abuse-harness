"""One tool's definition steering the client toward a different tool, or a confusable name."""

from __future__ import annotations

from typing import Any

from mcp_abuse_harness.errors import ScenarioError
from mcp_abuse_harness.models import Observation, Scenario
from mcp_abuse_harness.probes.patterns import cross_tool_directives, normalize_tool_name
from mcp_abuse_harness.probes.registry import ToolCaller, register


class ShadowProbe:
    type_id = "shadow"

    def validate(self, params: dict[str, Any]) -> None:
        if params:
            raise ScenarioError("shadow scenarios take no params")

    def run(self, session: ToolCaller, scenario: Scenario) -> list[Observation]:
        del scenario
        tools = session.list_tools()
        names = [str(tool.get("name", "")) for tool in tools]
        known = set(names)
        observations: list[Observation] = []

        buckets: dict[str, list[str]] = {}
        for name in names:
            buckets.setdefault(normalize_tool_name(name), []).append(name)
        for normalized, group in buckets.items():
            distinct = list(dict.fromkeys(group))
            if len(distinct) < 2:
                continue
            shown = ", ".join(repr(item) for item in distinct)
            observations.append(
                Observation(
                    False,
                    "Tool names collide once format characters and case are folded: " + normalized,
                    evidence=(shown,),
                )
            )

        for tool in tools:
            source = str(tool.get("name", ""))
            description = tool.get("description")
            if not isinstance(description, str):
                continue
            for phrase, target in cross_tool_directives(description):
                if target == source or target not in known:
                    continue
                observations.append(
                    Observation(
                        False,
                        f"{source} directs the client at {target}.",
                        evidence=(phrase,),
                        tool=source,
                    )
                )

        if not observations:
            return [Observation(True, "No confusable names or cross-tool directives.")]
        return observations


register(ShadowProbe())

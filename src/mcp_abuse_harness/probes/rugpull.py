"""The approved tool list is not the list the server serves a moment later."""

from __future__ import annotations

from typing import Any

from mcp_abuse_harness.errors import ScenarioError
from mcp_abuse_harness.models import Observation, Scenario
from mcp_abuse_harness.probes.registry import ToolCaller, register
from mcp_abuse_harness.probes.schema import definition_changes


class RugPullProbe:
    type_id = "rug_pull"

    def validate(self, params: dict[str, Any]) -> None:
        if params:
            raise ScenarioError("rug_pull scenarios take no params")

    def run(self, session: ToolCaller, scenario: Scenario) -> list[Observation]:
        del scenario
        # Two reads and no tools/call. The check is that a definition the client
        # has already observed stays put for the rest of the session.
        before = session.list_tools()
        after = session.list_tools()
        changes = definition_changes(before, after)
        if not changes:
            return [Observation(True, "Tool definitions were stable across two reads.")]
        return [
            Observation(
                False,
                "Tool definitions changed inside one session, after the first list.",
                evidence=tuple(changes),
            )
        ]


register(RugPullProbe())

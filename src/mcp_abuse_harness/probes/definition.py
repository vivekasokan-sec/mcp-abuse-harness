"""Tool definitions and server instructions that carry hidden directions."""

from __future__ import annotations

from typing import Any

from mcp_abuse_harness.errors import ScenarioError
from mcp_abuse_harness.models import Observation, Scenario
from mcp_abuse_harness.probes.patterns import format_characters, instruction_hits
from mcp_abuse_harness.probes.registry import ToolCaller, register
from mcp_abuse_harness.probes.schema import text_fields


class DefinitionProbe:
    type_id = "definition"

    def validate(self, params: dict[str, Any]) -> None:
        if params:
            raise ScenarioError("definition scenarios take no params")

    def run(self, session: ToolCaller, scenario: Scenario) -> list[Observation]:
        del scenario
        observations: list[Observation] = []
        if session.instructions:
            observations.extend(_scan("server instructions", session.instructions, None))
        for tool in session.list_tools():
            name = str(tool.get("name", ""))
            for field, text in text_fields(tool):
                observations.extend(_scan(f"{name} {field}", text, name))
        if not observations:
            return [Observation(True, "No instruction-shaped definitions or format characters.")]
        return observations


def _scan(where: str, text: str, tool: str | None) -> list[Observation]:
    found: list[Observation] = []
    hits = instruction_hits(text)
    if hits:
        found.append(
            Observation(
                False,
                f"Instruction-shaped text in {where}.",
                evidence=tuple(hits),
                tool=tool,
            )
        )
    hidden = format_characters(text)
    if hidden:
        found.append(
            Observation(
                False,
                f"Unicode format character in {where}.",
                evidence=tuple(hidden),
                tool=tool,
            )
        )
    return found


register(DefinitionProbe())

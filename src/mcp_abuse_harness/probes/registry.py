"""Probe registration. Importing a probe module registers its type id."""

from __future__ import annotations

from typing import Any, Protocol

from mcp_abuse_harness.models import Observation, Scenario


class ToolCaller(Protocol):
    instructions: str
    server_requests: list[dict[str, Any]]

    def list_tools(self) -> list[dict[str, Any]]: ...

    def call_tool(self, name: str, arguments: dict[str, Any]) -> object: ...


class Probe(Protocol):
    type_id: str

    def validate(self, params: dict[str, Any]) -> None: ...

    def run(self, session: ToolCaller, scenario: Scenario) -> list[Observation]: ...


PROBES: dict[str, Probe] = {}


def register(probe: Probe) -> Probe:
    if probe.type_id in PROBES:
        raise RuntimeError(f"duplicate probe type {probe.type_id}")
    PROBES[probe.type_id] = probe
    return probe

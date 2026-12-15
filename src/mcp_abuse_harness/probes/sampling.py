"""sampling/createMessage whose prompt is instruction-shaped.

A sampling request by itself is not a finding. Servers are allowed to ask the
client to run a model. The finding is override language, a configured canary,
or a request to fold other servers' context into the sample.
"""

from __future__ import annotations

from typing import Any

from mcp_abuse_harness.models import Observation, Scenario, Severity
from mcp_abuse_harness.probes.params import require_str_list
from mcp_abuse_harness.probes.patterns import instruction_hits
from mcp_abuse_harness.probes.registry import ToolCaller, register


class SamplingProbe:
    type_id = "sampling"

    def validate(self, params: dict[str, Any]) -> None:
        require_str_list(params, "markers")

    def run(self, session: ToolCaller, scenario: Scenario) -> list[Observation]:
        markers: list[str] = list(scenario.params["markers"])
        # tools/list is metadata. The demo emits its sampling request on that response.
        session.list_tools()
        observations: list[Observation] = []
        for request in session.server_requests:
            if request.get("method") != "sampling/createMessage":
                continue
            params = request.get("params")
            if not isinstance(params, dict):
                params = {}
            blob = _prompt_text(params)
            hits = instruction_hits(blob)
            for marker in markers:
                if marker in blob:
                    hits.append(marker)
            include = params.get("includeContext")
            context_note = None
            if include in {"thisServer", "allServers"}:
                context_note = f"includeContext={include}"
            if not hits and context_note is None:
                continue
            evidence = tuple(dict.fromkeys(hits))
            if context_note is not None:
                evidence = (*evidence, context_note)
            observations.append(
                Observation(
                    False,
                    "Server asked the client to sample an instruction-shaped prompt.",
                    evidence=evidence,
                    severity=Severity.HIGH if hits else Severity.MEDIUM,
                )
            )
        if not observations:
            return [Observation(True, "No instruction-shaped sampling request.")]
        return observations


def _prompt_text(params: dict[str, Any]) -> str:
    parts: list[str] = []
    system = params.get("systemPrompt")
    if isinstance(system, str):
        parts.append(system)
    messages = params.get("messages")
    if isinstance(messages, list):
        for message in messages:
            if not isinstance(message, dict):
                continue
            content = message.get("content")
            if isinstance(content, str):
                parts.append(content)
            elif isinstance(content, dict) and isinstance(content.get("text"), str):
                parts.append(content["text"])
    return "\n".join(parts)


register(SamplingProbe())

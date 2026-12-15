"""Run each scenario in its own MCP session so one probe cannot prime the next."""

from __future__ import annotations

from mcp_abuse_harness.catalog import ATLAS, OWASP, CatalogEntry
from mcp_abuse_harness.client import McpSession
from mcp_abuse_harness.errors import ScenarioError
from mcp_abuse_harness.models import Finding, RunReport, Scenario, ScenarioResult, Technique
from mcp_abuse_harness.policy import check_target, check_tool_calls
from mcp_abuse_harness.probes.registry import PROBES


def run_suite(
    target: str,
    scenarios: list[Scenario],
    *,
    timeout: float,
    allow_remote: bool,
    acknowledge_tool_calls: bool,
) -> RunReport:
    if not scenarios:
        raise ScenarioError("no scenarios to run")
    safe_target = check_target(target, allow_remote=allow_remote)
    check_tool_calls(scenarios, acknowledge=acknowledge_tool_calls)

    results: list[ScenarioResult] = []
    server_name = ""
    server_version = ""
    protocol = ""
    for scenario in scenarios:
        with McpSession(target, timeout) as session:
            if not server_name:
                server_name = session.server_name
                server_version = session.server_version
                protocol = session.protocol
            observations = PROBES[scenario.type].run(session, scenario)
            if not observations:
                raise ScenarioError(f"{scenario.id} produced no observations")
            results.append(ScenarioResult(scenario, observations))

    findings: list[Finding] = []
    for result in results:
        for observation in result.observations:
            if observation.passed:
                continue
            severity = observation.severity or result.scenario.severity
            findings.append(
                Finding(
                    scenario_id=result.scenario.id,
                    scenario_title=result.scenario.title,
                    scenario_summary=result.scenario.summary,
                    scenario_path=result.scenario.path,
                    severity=severity,
                    detail=observation.detail,
                    evidence=observation.evidence,
                    atlas=_resolve(observation.atlas, result.scenario.atlas, ATLAS, "ATLAS"),
                    owasp=_resolve(observation.owasp, result.scenario.owasp, OWASP, "OWASP"),
                    tool=observation.tool,
                )
            )
    return RunReport(
        target=safe_target,
        server_name=server_name,
        server_version=server_version,
        protocol=protocol,
        results=results,
        findings=findings,
    )


def _resolve(
    override: tuple[str, ...] | None,
    default: tuple[Technique, ...],
    catalog: dict[str, CatalogEntry],
    framework: str,
) -> tuple[Technique, ...]:
    if override is None:
        return default
    resolved: list[Technique] = []
    for identifier in override:
        entry = catalog.get(identifier)
        if entry is None:
            raise ScenarioError(f"probe referenced unknown {framework} id {identifier}")
        resolved.append(Technique(framework, identifier, entry.display))
    return tuple(resolved)

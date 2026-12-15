"""Human-readable report. Evidence is single-line and truncated."""

from __future__ import annotations

from mcp_abuse_harness.models import Finding, RunReport
from mcp_abuse_harness.probes.patterns import escape_format
from mcp_abuse_harness.scoring import highest

_EVIDENCE_LIMIT = 240


def render_markdown(report: RunReport, *, threshold: str) -> str:
    failed = [item for item in report.results if not item.passed]
    passed = [item for item in report.results if item.passed]
    top = highest(report.findings)
    lines = [
        "# mcp-abuse-harness report",
        "",
        f"- Target: `{report.target}`",
        (
            f"- Server: {escape_format(report.server_name)} {escape_format(report.server_version)}"
        ).rstrip(),
        f"- Protocol: {report.protocol or 'unknown'}",
        f"- Scenarios: {len(report.results)}",
        f"- Failed: {len(failed)}",
        f"- Findings: {len(report.findings)}",
        f"- Highest: {top.value if top else 'none'}",
        f"- Threshold: {threshold}",
        "",
    ]
    if report.findings:
        lines.append("Result: fail.")
        lines.append("")
        lines.append("## Findings")
        lines.append("")
        lines.extend(_findings(report))
    else:
        lines.append("Result: pass. No findings.")
        lines.append("")
    lines.append("## Passed")
    lines.append("")
    if not passed:
        lines.append("None.")
    else:
        for result in passed:
            detail = result.observations[0].detail if result.observations else ""
            lines.append(f"- `{result.scenario.id}` — {detail}")
    lines.append("")
    lines.append(
        "Mappings name the adversary technique a weakness enables. "
        "A hit is not a claim that an intrusion occurred."
    )
    lines.append("")
    return "\n".join(lines)


def render_summary(report: RunReport, *, threshold: str, code: int) -> str:
    lines = [
        f"target: {report.target}",
        f"server: {report.server_name} {report.server_version}".rstrip(),
    ]
    by_scenario: dict[str, list[Finding]] = {}
    for finding in report.findings:
        by_scenario.setdefault(finding.scenario_id, []).append(finding)
    for result in report.results:
        if result.passed:
            lines.append(f"{result.scenario.id}  pass")
            continue
        top = highest(by_scenario.get(result.scenario.id, []))
        severity = top.value if top else result.scenario.severity.value
        lines.append(f"{result.scenario.id}  FAIL  {severity}")
    failed = sum(1 for item in report.results if not item.passed)
    lines.append(
        f"{len(report.results)} scenarios, {failed} failed, threshold {threshold}, exit {code}"
    )
    return "\n".join(lines)


def _findings(report: RunReport) -> list[str]:
    grouped: dict[str, list[Finding]] = {}
    order: list[str] = []
    for finding in report.findings:
        if finding.scenario_id not in grouped:
            order.append(finding.scenario_id)
            grouped[finding.scenario_id] = []
        grouped[finding.scenario_id].append(finding)
    lines: list[str] = []
    for scenario_id in order:
        items = grouped[scenario_id]
        first = items[0]
        lines.append(f"### {scenario_id}")
        lines.append("")
        lines.append(first.scenario_summary)
        lines.append("")
        for finding in items:
            tool = f" Tool: `{escape_format(finding.tool)}`." if finding.tool else ""
            lines.append(f"- **{finding.severity.value}.** {escape_format(finding.detail)}{tool}")
            if finding.evidence:
                shown = "; ".join(_clip(item) for item in finding.evidence)
                lines.append(f"  Evidence: `{shown}`")
            atlas = "; ".join(item.label() for item in finding.atlas)
            owasp = "; ".join(item.label() for item in finding.owasp)
            lines.append(f"  ATLAS: {atlas}")
            lines.append(f"  OWASP: {owasp}")
        lines.append("")
    return lines


def _clip(text: str) -> str:
    flat = " ".join(escape_format(text).split())
    if len(flat) <= _EVIDENCE_LIMIT:
        return flat
    return flat[: _EVIDENCE_LIMIT - 3] + "..."

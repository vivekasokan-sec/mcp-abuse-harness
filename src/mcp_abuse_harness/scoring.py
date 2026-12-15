"""Thresholds. A finding below the threshold is still reported; it does not fail CI."""

from __future__ import annotations

from mcp_abuse_harness.models import SEVERITY_RANK, Finding, Severity


def exit_code(findings: list[Finding], threshold: Severity) -> int:
    limit = SEVERITY_RANK[threshold]
    if any(SEVERITY_RANK[item.severity] >= limit for item in findings):
        return 1
    return 0


def highest(findings: list[Finding]) -> Severity | None:
    if not findings:
        return None
    return max(findings, key=lambda item: SEVERITY_RANK[item.severity]).severity

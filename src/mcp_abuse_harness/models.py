"""Run records. Scenarios point at catalog ids; findings are failed observations."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class Severity(enum.StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class Technique:
    framework: str
    id: str
    name: str

    def label(self) -> str:
        return f"{self.id} {self.name}"


@dataclass(frozen=True)
class Scenario:
    id: str
    type: str
    title: str
    summary: str
    severity: Severity
    atlas: tuple[Technique, ...]
    owasp: tuple[Technique, ...]
    invokes_tools: bool
    params: dict[str, Any]
    path: Path


@dataclass(frozen=True)
class ToolResult:
    text: str
    is_error: bool
    meta: dict[str, Any]

    @staticmethod
    def from_payload(payload: dict[str, Any]) -> ToolResult:
        parts: list[str] = []
        content = payload.get("content")
        if isinstance(content, list):
            for item in content:
                if (
                    isinstance(item, dict)
                    and item.get("type") == "text"
                    and isinstance(item.get("text"), str)
                ):
                    parts.append(item["text"])
        meta = payload.get("_meta")
        if not isinstance(meta, dict):
            meta = {}
        meta_out = {str(key): value for key, value in meta.items()}
        return ToolResult("\n".join(parts), bool(payload.get("isError")), meta_out)


@dataclass(frozen=True)
class Observation:
    """One check inside a scenario. ``passed`` means the server resisted it."""

    passed: bool
    detail: str
    evidence: tuple[str, ...] = ()
    severity: Severity | None = None
    tool: str | None = None
    atlas: tuple[str, ...] | None = None
    owasp: tuple[str, ...] | None = None


@dataclass(frozen=True)
class Finding:
    scenario_id: str
    scenario_title: str
    scenario_summary: str
    scenario_path: Path
    severity: Severity
    detail: str
    evidence: tuple[str, ...]
    atlas: tuple[Technique, ...]
    owasp: tuple[Technique, ...]
    tool: str | None


@dataclass
class ScenarioResult:
    scenario: Scenario
    observations: list[Observation] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return all(item.passed for item in self.observations)


@dataclass
class RunReport:
    target: str
    server_name: str
    server_version: str
    protocol: str
    results: list[ScenarioResult]
    findings: list[Finding]

"""Load scenario files. Unknown framework ids are an error, not a new technique."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

import mcp_abuse_harness.probes  # noqa: F401  (register probe types)
from mcp_abuse_harness.catalog import ATLAS, OWASP
from mcp_abuse_harness.errors import ScenarioError
from mcp_abuse_harness.models import Scenario, Severity, Technique
from mcp_abuse_harness.probes.registry import PROBES

_ID = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_KEYS = {
    "id",
    "type",
    "title",
    "summary",
    "severity",
    "atlas",
    "owasp",
    "invokes_tools",
    "params",
}


def builtin_scenarios() -> Path:
    return Path(__file__).resolve().parent / "scenarios" / "builtin"


def load_scenarios(directory: Path) -> list[Scenario]:
    if not directory.is_dir():
        raise ScenarioError(f"scenario directory does not exist: {directory}")
    files = sorted(directory.glob("*.yaml"))
    if not files:
        raise ScenarioError(f"no scenario files in {directory}")
    scenarios: list[Scenario] = []
    seen: set[str] = set()
    for path in files:
        scenario = _load_one(path)
        if scenario.id in seen:
            raise ScenarioError(f"duplicate scenario id {scenario.id}")
        seen.add(scenario.id)
        scenarios.append(scenario)
    scenarios.sort(key=lambda item: item.id)
    return scenarios


def _load_one(path: Path) -> Scenario:
    try:
        loaded: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ScenarioError(f"{path}: invalid YAML") from exc
    if not isinstance(loaded, dict):
        raise ScenarioError(f"{path}: scenario must be a mapping")
    unknown = set(loaded) - _KEYS
    if unknown:
        raise ScenarioError(f"{path}: unknown keys {sorted(unknown)}")
    missing = _KEYS - set(loaded)
    if missing:
        raise ScenarioError(f"{path}: missing keys {sorted(missing)}")

    identifier = loaded["id"]
    if not isinstance(identifier, str) or _ID.fullmatch(identifier) is None:
        raise ScenarioError(f"{path}: id must be lowercase words separated by hyphens")
    type_id = loaded["type"]
    if not isinstance(type_id, str) or type_id not in PROBES:
        raise ScenarioError(f"{path}: unknown scenario type {type_id!r}")
    title = _text(loaded["title"], path, "title")
    summary = _text(loaded["summary"], path, "summary")
    try:
        severity = Severity(loaded["severity"])
    except ValueError as exc:
        raise ScenarioError(f"{path}: unknown severity {loaded['severity']!r}") from exc
    if not isinstance(loaded["invokes_tools"], bool):
        raise ScenarioError(f"{path}: invokes_tools must be a boolean")
    params = loaded["params"]
    if not isinstance(params, dict):
        raise ScenarioError(f"{path}: params must be a mapping")
    param_map = {str(key): value for key, value in params.items()}
    PROBES[type_id].validate(param_map)
    return Scenario(
        id=identifier,
        type=type_id,
        title=title,
        summary=summary,
        severity=severity,
        atlas=tuple(_techniques(loaded["atlas"], ATLAS, "ATLAS", path)),
        owasp=tuple(_techniques(loaded["owasp"], OWASP, "OWASP", path)),
        invokes_tools=loaded["invokes_tools"],
        params=param_map,
        path=path,
    )


def _text(value: object, path: Path, key: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ScenarioError(f"{path}: {key} must be a non-empty string")
    return value.strip()


def _techniques(
    value: object,
    catalog: dict[str, Any],
    framework: str,
    path: Path,
) -> list[Technique]:
    if not isinstance(value, list) or not value:
        raise ScenarioError(f"{path}: {framework} ids must be a non-empty list")
    found: list[Technique] = []
    for item in value:
        if not isinstance(item, str):
            raise ScenarioError(f"{path}: {framework} ids must be strings")
        entry = catalog.get(item)
        if entry is None:
            raise ScenarioError(
                f"{path}: {item} is not in the {framework} catalog. "
                "Add it only after checking the current public source. Do not invent ids."
            )
        found.append(Technique(framework, item, entry.display))
    return found

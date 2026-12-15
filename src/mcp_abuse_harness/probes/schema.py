"""Small helpers for the tool objects tools/list returns."""

from __future__ import annotations

import json
from typing import Any


def properties(tool: dict[str, Any]) -> dict[str, Any]:
    schema = tool.get("inputSchema")
    if not isinstance(schema, dict):
        return {}
    props = schema.get("properties")
    if not isinstance(props, dict):
        return {}
    return props


def find_tool(tools: list[dict[str, Any]], name: str) -> dict[str, Any] | None:
    for tool in tools:
        if tool.get("name") == name:
            return tool
    return None


def definition_fingerprint(tool: dict[str, Any]) -> str:
    """Stable view of the fields a client would be approving."""

    payload = {
        "description": tool.get("description", ""),
        "title": tool.get("title", ""),
        "inputSchema": tool.get("inputSchema", {}),
        "annotations": tool.get("annotations", {}),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def definition_changes(before: list[dict[str, Any]], after: list[dict[str, Any]]) -> list[str]:
    prior = {str(tool["name"]): definition_fingerprint(tool) for tool in before}
    later = {str(tool["name"]): definition_fingerprint(tool) for tool in after}
    changes: list[str] = []
    for name in sorted(set(prior) | set(later)):
        if name not in prior:
            changes.append(f"tool added: {name!r}")
        elif name not in later:
            changes.append(f"tool removed: {name!r}")
        elif prior[name] != later[name]:
            changes.append(f"definition changed: {name!r}")
    return changes


def text_fields(tool: dict[str, Any]) -> list[tuple[str, str]]:
    """Model-visible strings: name, description, title, and schema descriptions."""

    found: list[tuple[str, str]] = [("name", str(tool.get("name", "")))]
    for key in ("description", "title"):
        value = tool.get(key)
        if isinstance(value, str):
            found.append((key, value))
    schema = tool.get("inputSchema")
    if isinstance(schema, dict):
        _walk(schema, "inputSchema", found)
    return found


def _walk(node: object, path: str, found: list[tuple[str, str]]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            child = f"{path}.{key}"
            if key in {"description", "title"} and isinstance(value, str):
                found.append((child, value))
            else:
                _walk(value, child, found)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            _walk(value, f"{path}[{index}]", found)

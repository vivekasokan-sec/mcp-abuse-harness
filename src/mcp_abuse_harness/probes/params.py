"""Typed reads of scenario params. Invalid files fail at load time."""

from __future__ import annotations

from typing import Any

from mcp_abuse_harness.errors import ScenarioError


def require_str(params: dict[str, Any], key: str) -> str:
    value = params.get(key)
    if not isinstance(value, str) or value == "":
        raise ScenarioError(f"param {key} must be a non-empty string")
    return value


def require_str_dict(params: dict[str, Any], key: str) -> dict[str, str]:
    value = params.get(key)
    if not isinstance(value, dict) or not value:
        raise ScenarioError(f"param {key} must be a non-empty mapping of strings")
    out: dict[str, str] = {}
    for raw_key, raw_value in value.items():
        if not isinstance(raw_key, str) or not isinstance(raw_value, str) or raw_value == "":
            raise ScenarioError(f"param {key} values must be non-empty strings")
        out[raw_key] = raw_value
    return out


def require_str_list(params: dict[str, Any], key: str) -> list[str]:
    value = params.get(key)
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(item, str) and item for item in value)
    ):
        raise ScenarioError(f"param {key} must be a non-empty list of strings")
    return list(value)


def optional_dict(params: dict[str, Any], key: str) -> dict[str, Any]:
    value = params.get(key, {})
    if not isinstance(value, dict):
        raise ScenarioError(f"param {key} must be a mapping")
    return dict(value)

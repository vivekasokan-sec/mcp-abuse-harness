"""Rails that keep a mistaken invocation from calling a server."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from mcp_abuse_harness.errors import UsageError
from mcp_abuse_harness.models import Scenario

_URL = re.compile(r"(?i)\bhttps?://")
# Metacharacters that would matter if a careless scenario reached a shell.
# The demo never has a shell. The check is here so a scenario file cannot grow one.
_SHELL = re.compile(r"[;&|`$><]|\$\(")


def check_target(url: str, *, allow_remote: bool) -> str:
    """Validate ``url`` and return the form that is safe to print.

    Userinfo, queries, and fragments are rejected so a token pasted into the
    URL is not stored in a report or forwarded.
    """

    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise UsageError("target must be an http or https URL")
    if parsed.username is not None or parsed.password is not None:
        raise UsageError("target URL must not contain credentials")
    if parsed.query or parsed.fragment:
        raise UsageError("target URL must not contain a query or fragment")
    host = parsed.hostname
    if not host:
        raise UsageError("target URL is missing a host")
    if not parsed.path or parsed.path == "/":
        raise UsageError("target must include the MCP path, for example http://127.0.0.1:8710/mcp")
    if not allow_remote and not _loopback(host):
        raise UsageError(
            "target is not loopback. Re-run with --allow-remote only for a server you are "
            "authorized to test."
        )
    return url


def check_tool_calls(scenarios: list[Scenario], *, acknowledge: bool) -> None:
    invoking = [item.id for item in scenarios if item.invokes_tools]
    if invoking and not acknowledge:
        names = ", ".join(invoking)
        raise UsageError(
            "refusing to call tools without --acknowledge-tool-calls. "
            f"These scenarios invoke tools: {names}."
        )


def check_arguments(tool: str, arguments: dict[str, object]) -> None:
    """Reject argument shapes this harness will not put on the wire."""

    for key, value in arguments.items():
        if isinstance(value, str):
            if _URL.search(value):
                raise UsageError(f"refusing {tool} argument {key!r}: URLs are not sent")
            if _SHELL.search(value):
                raise UsageError(
                    f"refusing {tool} argument {key!r}: shell metacharacters are not sent"
                )
            continue
        if isinstance(value, (bool, int, float)) or value is None:
            continue
        raise UsageError(f"refusing {tool} argument {key!r}: only scalar values are sent")


def _loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False

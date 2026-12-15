"""Importing this package registers every builtin probe type."""

from mcp_abuse_harness.probes import (  # noqa: F401
    boundary,
    definition,
    deputy,
    rugpull,
    runtime,
    sampling,
    scope,
    shadow,
)
from mcp_abuse_harness.probes.registry import PROBES

__all__ = ["PROBES"]

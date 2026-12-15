"""Errors the CLI turns into exit codes. Bugs are not caught."""


class UsageError(Exception):
    """The invocation is refused before a probe runs."""


class ScenarioError(Exception):
    """A scenario file is invalid."""


class TargetError(Exception):
    """The MCP endpoint could not be spoken to."""


class RpcError(Exception):
    """The server returned a JSON-RPC error for a request."""

    def __init__(self, method: str, code: int, message: str) -> None:
        super().__init__(f"{method} failed ({code}): {message}")
        self.method = method
        self.code = code
        self.rpc_message = message

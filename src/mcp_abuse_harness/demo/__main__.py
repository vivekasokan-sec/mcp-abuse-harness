"""Run one demo server. Bind address defaults to loopback."""

from __future__ import annotations

import argparse
import os
import sys

from mcp_abuse_harness.demo.behaviors import make_behavior
from mcp_abuse_harness.demo.transport import DemoServer


def main(argv: list[str] | None = None) -> int:
    env_port = os.environ.get("MAH_PORT")
    parser = argparse.ArgumentParser(
        description=(
            "Contained MCP notes demo. Vulnerable mode is intentional "
            "and does not leave the data directory."
        )
    )
    parser.add_argument(
        "--mode",
        choices=("vulnerable", "hardened"),
        default=os.environ.get("MAH_MODE"),
    )
    parser.add_argument("--host", default=os.environ.get("MAH_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(env_port) if env_port else None)
    args = parser.parse_args(argv)
    if args.mode is None or args.port is None:
        parser.error("set --mode and --port, or MAH_MODE and MAH_PORT")
    if args.mode == "vulnerable" and args.host not in {"127.0.0.1", "::1", "localhost"}:
        print(
            "warning: vulnerable demo is bound to a non-loopback address; "
            "publish the container port on 127.0.0.1 only",
            file=sys.stderr,
        )
    server = DemoServer((args.host, args.port), make_behavior(args.mode))
    label = {"vulnerable": "viveka-web", "hardened": "viveka-cl1"}.get(args.mode, args.mode)
    print(f"{label} http://{args.host}:{args.port}/mcp", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())

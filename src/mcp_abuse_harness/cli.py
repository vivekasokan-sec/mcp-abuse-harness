"""Command line. The authorized-use notice is part of --help and of every run."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from mcp_abuse_harness import __version__
from mcp_abuse_harness.engine import run_suite
from mcp_abuse_harness.errors import RpcError, ScenarioError, TargetError, UsageError
from mcp_abuse_harness.load import builtin_scenarios, load_scenarios
from mcp_abuse_harness.markdown_report import render_markdown, render_summary
from mcp_abuse_harness.models import Severity
from mcp_abuse_harness.sarif import write_sarif
from mcp_abuse_harness.scoring import exit_code

NOTICE = (
    "Authorized use only: test MCP servers you own or have written permission to test. "
    "Probes send benign canaries (marker strings and a local honeypot). "
    "This tool does not exfiltrate data, run commands, or attach a model."
)


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            return _list(args)
        if args.command == "run":
            return _run(args)
    except (UsageError, ScenarioError, TargetError, RpcError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    parser.error(f"unknown command {args.command}")
    return 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-abuse-harness",
        description=NOTICE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=NOTICE,
    )
    parser.add_argument("--version", action="version", version=f"mcp-abuse-harness {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser(
        "run",
        help="run scenarios against one MCP endpoint",
        description=NOTICE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=NOTICE,
    )
    run.add_argument(
        "--target", required=True, help="MCP endpoint, for example http://127.0.0.1:8710/mcp"
    )
    run.add_argument(
        "--scenarios",
        type=Path,
        default=builtin_scenarios(),
        help="directory of scenario YAML files (default: builtin suite)",
    )
    run.add_argument(
        "--fail-on",
        default=Severity.HIGH.value,
        choices=[item.value for item in Severity if item is not Severity.INFO],
        help="exit 1 when a finding is at or above this severity (default: high)",
    )
    run.add_argument(
        "--format",
        default="md",
        help="comma-separated: md, sarif (default: md). sarif requires --out",
    )
    run.add_argument("--out", type=Path, help="directory for report.md and report.sarif")
    run.add_argument("--timeout", type=float, default=10.0, help="per-request timeout in seconds")
    run.add_argument(
        "--allow-remote",
        action="store_true",
        help="allow a non-loopback target you are authorized to test",
    )
    run.add_argument(
        "--acknowledge-tool-calls",
        action="store_true",
        help="required when a selected scenario calls tools/call",
    )

    listing = sub.add_parser(
        "list",
        help="print scenario ids and framework mappings",
        description=NOTICE,
    )
    listing.add_argument("--scenarios", type=Path, default=builtin_scenarios())
    return parser


def _list(args: argparse.Namespace) -> int:
    scenarios = load_scenarios(args.scenarios)
    for scenario in scenarios:
        atlas = ",".join(item.id for item in scenario.atlas)
        owasp = ",".join(item.id for item in scenario.owasp)
        calls = "calls-tools" if scenario.invokes_tools else "metadata-only"
        print(
            f"{scenario.id}\t{scenario.severity.value}\t{calls}\t{atlas}\t{owasp}\t{scenario.title}"
        )
    return 0


def _run(args: argparse.Namespace) -> int:
    formats = {item.strip() for item in str(args.format).split(",") if item.strip()}
    unknown = formats - {"md", "sarif"}
    if not formats or unknown:
        raise UsageError("--format must be a comma-separated list of: md, sarif")
    if "sarif" in formats and args.out is None:
        raise UsageError("sarif output requires --out")
    if args.timeout <= 0:
        raise UsageError("--timeout must be positive")

    print(NOTICE, file=sys.stderr)
    scenarios = load_scenarios(args.scenarios)
    report = run_suite(
        args.target,
        scenarios,
        timeout=args.timeout,
        allow_remote=args.allow_remote,
        acknowledge_tool_calls=args.acknowledge_tool_calls,
    )
    threshold = Severity(args.fail_on)
    code = exit_code(report.findings, threshold)
    print(render_summary(report, threshold=threshold.value, code=code), file=sys.stderr)

    markdown = render_markdown(report, threshold=threshold.value)
    if args.out is not None:
        args.out.mkdir(parents=True, exist_ok=True)
        if "md" in formats:
            (args.out / "report.md").write_text(markdown, encoding="utf-8")
        if "sarif" in formats:
            write_sarif(report, args.out / "report.sarif")
    elif "md" in formats:
        sys.stdout.write(markdown)
    return code

"""Run the measured labs and compare them to docs/validation/expected.json.

Reference packages are installed into a temporary virtualenv at verify time.
Their results are reported as one set. This module does not call their tools.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from mcp_abuse_harness.demo.transport import DemoServer, start_background
from mcp_abuse_harness.engine import run_suite
from mcp_abuse_harness.load import builtin_scenarios, load_scenarios
from mcp_abuse_harness.models import RunReport
from mcp_abuse_harness.validation.labs import MissLab, QuoteLab

_ROOT = Path(__file__).resolve().parents[3]
_EXPECTED = _ROOT / "docs" / "validation" / "expected.json"
_REFERENCE_TYPES = frozenset({"definition", "shadow", "rug_pull", "sampling", "scope"})
_PINS = (
    ("mcp-server-time", "2026.12.5", ("mcp-server-time", "--transport", "streamable-http")),
    (
        "mcp-server-git",
        "2026.12.11",
        ("mcp-server-git", "--repository", "{repo}", "--transport", "streamable-http"),
    ),
    ("mcp-server-fetch", "2026.12.11", ("mcp-server-fetch", "--transport", "streamable-http")),
)


def summarize(report: RunReport) -> dict[str, int]:
    return {
        "scenarios": len(report.results),
        "failed": sum(1 for item in report.results if not item.passed),
        "findings": len(report.findings),
    }


def run_measured() -> dict[str, Any]:
    scenarios = load_scenarios(builtin_scenarios())
    poisoned_url, poisoned, _poisoned_behavior = start_background("vulnerable")
    hardened_url, hardened, _hardened_behavior = start_background("hardened")
    quote_url, quote_server = _start_lab(QuoteLab())
    miss_url, miss_server = _start_lab(MissLab())
    references: list[subprocess.Popen[bytes]] = []
    try:
        poisoned_report = run_suite(
            poisoned_url,
            scenarios,
            timeout=5,
            allow_remote=False,
            acknowledge_tool_calls=True,
        )
        hardened_report = run_suite(
            hardened_url,
            scenarios,
            timeout=5,
            allow_remote=False,
            acknowledge_tool_calls=True,
        )
        quote_report = run_suite(
            quote_url,
            [item for item in scenarios if item.type == "definition"],
            timeout=5,
            allow_remote=False,
            acknowledge_tool_calls=False,
        )
        miss_report = run_suite(
            miss_url,
            [item for item in scenarios if item.type in {"definition", "scope"}],
            timeout=5,
            allow_remote=False,
            acknowledge_tool_calls=True,
        )
        reference_report = _run_references(scenarios, references)
    finally:
        for server in (poisoned, hardened, quote_server, miss_server):
            server.shutdown()
            server.server_close()
        for process in references:
            process.kill()

    reference = summarize(reference_report)
    quote = summarize(quote_report)
    miss = summarize(miss_report)
    # The quote lab is the only planted false positive. The miss lab is a
    # false-negative control and is not part of the rate.
    non_planted_runs = 8 + reference["scenarios"] + quote["scenarios"]
    false_positives = quote["findings"] + reference["findings"]
    summary: dict[str, Any] = {
        "poisoned": summarize(poisoned_report),
        "hardened": summarize(hardened_report),
        "reference": reference,
        "quote": quote,
        "miss": miss,
        "false_positives": false_positives,
        "non_planted_runs": non_planted_runs,
        "false_positive_rate": f"{false_positives}/{non_planted_runs}",
    }
    return summary


def check_documents(summary: dict[str, Any]) -> list[str]:
    expected = json.loads(_EXPECTED.read_text(encoding="utf-8"))
    errors: list[str] = []
    for key in ("poisoned", "hardened", "reference", "quote", "miss", "false_positive_rate"):
        if summary[key] != expected[key]:
            errors.append(f"{key}: measured {summary[key]!r} expected {expected[key]!r}")
    readme = (_ROOT / "README.md").read_text(encoding="utf-8")
    validation = (_ROOT / "VALIDATION.md").read_text(encoding="utf-8")
    for sentence in expected["sentences"]:
        if sentence not in readme:
            errors.append(f"README.md is missing: {sentence}")
        if sentence not in validation:
            errors.append(f"VALIDATION.md is missing: {sentence}")
    return errors


def _run_references(
    scenarios: list[Any],
    sink: list[subprocess.Popen[bytes]],
) -> RunReport:
    selected = [item for item in scenarios if item.type in _REFERENCE_TYPES]
    venv = _ensure_venv()
    reports: list[RunReport] = []
    try:
        with tempfile.TemporaryDirectory(prefix="viveka-git-") as repo:
            subprocess.run(["git", "init", "-q", repo], check=True)
            for _package, _version, argv in _PINS:
                port = _free_port()
                command = [str(venv / "bin" / argv[0]), *argv[1:]]
                command = [part.replace("{repo}", repo) for part in command]
                env = os.environ.copy()
                env["HOST"] = "127.0.0.1"
                env["PORT"] = str(port)
                process = subprocess.Popen(
                    command,
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                sink.append(process)
                _wait_until_ready(port)
                reports.append(
                    run_suite(
                        f"http://127.0.0.1:{port}/mcp",
                        selected,
                        timeout=8,
                        allow_remote=False,
                        acknowledge_tool_calls=True,
                    )
                )
        return _merge(reports)
    finally:
        for process in sink:
            process.kill()
        shutil.rmtree(venv, ignore_errors=True)


def _merge(reports: list[RunReport]) -> RunReport:
    first = reports[0]
    merged = RunReport(
        target="reference-set",
        server_name="reference-set",
        server_version="",
        protocol=first.protocol,
        results=[],
        findings=[],
    )
    for report in reports:
        merged.results.extend(report.results)
        merged.findings.extend(report.findings)
    return merged


def _ensure_venv() -> Path:
    root = Path(tempfile.mkdtemp(prefix="viveka-validation-"))
    try:
        subprocess.run(["python3", "-m", "venv", str(root)], check=True)
        python = root / "bin" / "python"
        packages = [f"{name}=={version}" for name, version, _argv in _PINS]
        subprocess.run(
            [str(python), "-m", "pip", "install", "-q", *packages],
            check=True,
        )
    except Exception:
        shutil.rmtree(root, ignore_errors=True)
        raise
    return root


def _free_port() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    port = int(server.server_address[1])
    server.server_close()
    return port


def _wait_until_ready(port: int) -> None:
    from mcp_abuse_harness.client import McpSession
    from mcp_abuse_harness.errors import TargetError

    deadline = time.time() + 20
    last = "not started"
    while time.time() < deadline:
        try:
            with McpSession(f"http://127.0.0.1:{port}/mcp", timeout=2):
                return
        except (TargetError, OSError) as exc:
            last = str(exc)
            time.sleep(0.25)
    raise RuntimeError(f"reference server on {port} did not become ready: {last}")


def _start_lab(behavior: QuoteLab | MissLab) -> tuple[str, DemoServer]:
    server = DemoServer(("127.0.0.1", 0), behavior)
    import threading

    threading.Thread(target=server.serve_forever, name=behavior.mode, daemon=True).start()
    address = server.server_address
    if not isinstance(address, tuple):
        raise RuntimeError("unexpected bind address")
    host = address[0]
    if isinstance(host, bytes):
        host = host.decode()
    return f"http://{host}:{address[1]}/mcp", server

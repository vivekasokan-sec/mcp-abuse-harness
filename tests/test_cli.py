from pathlib import Path

import pytest

from mcp_abuse_harness.cli import main
from mcp_abuse_harness.demo.transport import start_background


def test_help_states_the_authorized_use_limit(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        main(["--help"])
    assert caught.value.code == 0
    assert "written permission" in capsys.readouterr().out


def test_list_prints_mappings(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["list"]) == 0
    output = capsys.readouterr().out
    assert "confused-deputy" in output
    assert "AML.T0053" in output
    assert "LLM06:2025" in output


def test_run_refuses_tool_calls_without_acknowledgement(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["run", "--target", "http://127.0.0.1:9/mcp"])
    assert code == 2
    assert "acknowledge-tool-calls" in capsys.readouterr().err


def test_cli_exit_codes_match_the_demo(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    vulnerable_url, vulnerable, _behavior = start_background("vulnerable")
    hardened_url, hardened, _other = start_background("hardened")
    try:
        vuln_out = tmp_path / "vulnerable"
        hard_out = tmp_path / "hardened"
        vuln_code = main(
            [
                "run",
                "--target",
                vulnerable_url,
                "--acknowledge-tool-calls",
                "--fail-on",
                "high",
                "--format",
                "md,sarif",
                "--out",
                str(vuln_out),
            ]
        )
        hard_code = main(
            [
                "run",
                "--target",
                hardened_url,
                "--acknowledge-tool-calls",
                "--fail-on",
                "high",
                "--format",
                "md,sarif",
                "--out",
                str(hard_out),
            ]
        )
    finally:
        vulnerable.shutdown()
        vulnerable.server_close()
        hardened.shutdown()
        hardened.server_close()
    capsys.readouterr()
    assert vuln_code == 1
    assert hard_code == 0
    assert (vuln_out / "report.md").read_text(encoding="utf-8").startswith("# mcp-abuse-harness")
    sarif = (vuln_out / "report.sarif").read_text(encoding="utf-8")
    assert '"version": "2.1.0"' in sarif
    assert '"results": []' in (hard_out / "report.sarif").read_text(encoding="utf-8")

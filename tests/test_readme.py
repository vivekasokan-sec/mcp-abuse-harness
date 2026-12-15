from pathlib import Path

from mcp_abuse_harness.load import builtin_scenarios, load_scenarios

_ROOT = Path(__file__).resolve().parents[1]


def test_readme_names_every_builtin_scenario_and_mapping() -> None:
    parts = [_ROOT.joinpath("README.md").read_text(encoding="utf-8")]
    docs = _ROOT / "docs"
    if docs.is_dir():
        parts.extend(path.read_text(encoding="utf-8") for path in docs.rglob("*.md"))
    text = "\n".join(parts)
    assert "written permission" in text
    for scenario in load_scenarios(builtin_scenarios()):
        assert scenario.id in text, scenario.id
        for technique in (*scenario.atlas, *scenario.owasp):
            assert technique.id in text, technique.id

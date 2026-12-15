from pathlib import Path

import pytest

from mcp_abuse_harness.errors import ScenarioError
from mcp_abuse_harness.load import builtin_scenarios, load_scenarios


def test_builtin_suite_loads_and_ids_are_unique() -> None:
    scenarios = load_scenarios(builtin_scenarios())
    ids = [item.id for item in scenarios]
    assert ids == sorted(ids)
    assert len(ids) == len(set(ids)) == 8
    assert "confused-deputy" in ids
    assert "description-rug-pull" in ids


def test_unknown_atlas_id_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "bad.yaml").write_text(
        "\n".join(
            [
                "id: made-up",
                "type: definition",
                "title: Made up",
                "summary: Should not load.",
                "severity: high",
                "atlas: [AML.T9999]",
                "owasp: [LLM01:2025]",
                "invokes_tools: false",
                "params: {}",
                "",
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(ScenarioError, match=r"AML\.T9999"):
        load_scenarios(tmp_path)


def test_yaml_python_tags_are_rejected(tmp_path: Path) -> None:
    (tmp_path / "tag.yaml").write_text(
        "id: tagged\npayload: !!python/object/apply:builtins.eval ['1']\n",
        encoding="utf-8",
    )
    with pytest.raises(ScenarioError, match="invalid YAML"):
        load_scenarios(tmp_path)

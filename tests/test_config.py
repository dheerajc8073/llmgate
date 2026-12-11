from pathlib import Path

import pytest

from llmgate.config import load_suite_config


def test_load_suite_config_json_and_empty_cases_file(tmp_path: Path) -> None:
    cases_file = tmp_path / "empty.yaml"
    cases_file.write_text("", encoding="utf-8")

    cfg_file = tmp_path / "suite.json"
    cfg_file.write_text(
        '{"name": "json-suite", "provider": "replay", "cases_file": "empty.yaml"}',
        encoding="utf-8",
    )

    cfg = load_suite_config(cfg_file)
    assert cfg.name == "json-suite"
    assert cfg.cases == []


def test_load_suite_config_validates_types_and_bounds(tmp_path: Path) -> None:
    bad_gate = tmp_path / "bad_gate.yaml"
    bad_gate.write_text("name: bad\ngate:\n  min_pass_rate: 1.5\n", encoding="utf-8")
    with pytest.raises(ValueError, match="min_pass_rate"):
        load_suite_config(bad_gate)

    bad_cases = tmp_path / "bad_cases.yaml"
    bad_cases.write_text("name: bad\ncases: not-a-list\n", encoding="utf-8")
    with pytest.raises(ValueError, match="cases must be a list"):
        load_suite_config(bad_cases)

    bad_jsonl = tmp_path / "bad.jsonl"
    bad_jsonl.write_text("[1, 2, 3]\n", encoding="utf-8")
    suite_jsonl = tmp_path / "suite_jsonl.yaml"
    suite_jsonl.write_text("name: bad-jsonl\ncases_file: bad.jsonl\n", encoding="utf-8")
    with pytest.raises(ValueError, match="must be a JSON object"):
        load_suite_config(suite_jsonl)

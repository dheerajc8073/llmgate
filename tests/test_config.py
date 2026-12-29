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


def test_load_suite_config_validates_non_negative_gate_bounds_and_missing_files(
    tmp_path: Path,
) -> None:
    with pytest.raises(FileNotFoundError, match="Suite config file not found"):
        load_suite_config(tmp_path / "missing.yaml")

    missing_cases = tmp_path / "missing_cases.yaml"
    missing_cases.write_text("name: bad\ncases_file: nope.jsonl\n", encoding="utf-8")
    with pytest.raises(FileNotFoundError, match="Cases file not found"):
        load_suite_config(missing_cases)

    neg_cost = tmp_path / "neg_cost.yaml"
    neg_cost.write_text("name: bad\ngate:\n  max_total_cost_usd: -0.1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="max_total_cost_usd"):
        load_suite_config(neg_cost)

    neg_lat = tmp_path / "neg_lat.yaml"
    neg_lat.write_text("name: bad\ngate:\n  max_p95_latency_ms: -5\n", encoding="utf-8")
    with pytest.raises(ValueError, match="max_p95_latency_ms"):
        load_suite_config(neg_lat)


def test_load_suite_config_rejects_duplicate_case_ids(tmp_path: Path) -> None:
    dup_cfg = tmp_path / "dup.yaml"
    dup_cfg.write_text(
        "name: dup-suite\ncases:\n  - id: c1\n    prompt: hi\n  - id: c1\n    prompt: hello\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Duplicate case id"):
        load_suite_config(dup_cfg)


def test_load_suite_config_rejects_bool_and_non_finite_gate_thresholds(tmp_path: Path) -> None:
    bool_rate = tmp_path / "bool_rate.json"
    bool_rate.write_text('{"name": "bad", "gate": {"min_pass_rate": true}}', encoding="utf-8")
    with pytest.raises(ValueError, match="min_pass_rate"):
        load_suite_config(bool_rate)

    nan_cost = tmp_path / "nan_cost.yaml"
    nan_cost.write_text("name: bad\ngate:\n  max_total_cost_usd: .nan\n", encoding="utf-8")
    with pytest.raises(ValueError, match="max_total_cost_usd"):
        load_suite_config(nan_cost)

    inf_lat = tmp_path / "inf_lat.yaml"
    inf_lat.write_text("name: bad\ngate:\n  max_avg_latency_ms: .inf\n", encoding="utf-8")
    with pytest.raises(ValueError, match="max_avg_latency_ms"):
        load_suite_config(inf_lat)


def test_load_suite_config_reports_malformed_jsonl_yaml_and_non_dict_cases(tmp_path: Path) -> None:
    malformed_suite = tmp_path / "broken.json"
    malformed_suite.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="Malformed suite configuration"):
        load_suite_config(malformed_suite)

    malformed_jsonl = tmp_path / "broken.jsonl"
    malformed_jsonl.write_text('{"id": "c1", "prompt": "ok"}\n{broken\n', encoding="utf-8")
    suite_jsonl = tmp_path / "s_jsonl.yaml"
    suite_jsonl.write_text("name: s\ncases_file: broken.jsonl\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON on line 2"):
        load_suite_config(suite_jsonl)

    bad_yaml_cases = tmp_path / "cases.yaml"
    bad_yaml_cases.write_text("- 123\n", encoding="utf-8")
    suite_yaml = tmp_path / "s_yaml.yaml"
    suite_yaml.write_text("name: s\ncases_file: cases.yaml\n", encoding="utf-8")
    with pytest.raises(ValueError, match="must be mappings"):
        load_suite_config(suite_yaml)


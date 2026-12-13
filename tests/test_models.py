import pytest

from llmgate.models import Case, CheckSpec, EvalReport, GateThresholds


def test_check_spec_rejects_empty_type() -> None:
    with pytest.raises(ValueError, match="cannot be empty"):
        CheckSpec.from_raw("   ")
    with pytest.raises(ValueError, match="cannot be empty"):
        CheckSpec.from_raw({"type": ""})


def test_case_from_dict_validates_tags_checks_and_metadata() -> None:
    with pytest.raises(ValueError, match="tags must be a list"):
        Case.from_dict({"id": "c1", "prompt": "hi", "tags": "smoke"})

    with pytest.raises(ValueError, match="checks must be a list"):
        Case.from_dict({"id": "c1", "prompt": "hi", "checks": "no_pii"})

    with pytest.raises(ValueError, match="metadata must be a mapping"):
        Case.from_dict({"id": "c1", "prompt": "hi", "metadata": ["bad"]})


def test_eval_report_from_dict_missing_fields_raises_value_error() -> None:
    with pytest.raises(ValueError, match="missing required field"):
        EvalReport.from_dict({"suite_name": "only-name"})


def test_gate_thresholds_validates_bounds() -> None:
    with pytest.raises(ValueError, match="min_pass_rate"):
        GateThresholds(min_pass_rate=1.2)
    with pytest.raises(ValueError, match="max_total_cost_usd"):
        GateThresholds(max_total_cost_usd=-0.01)
    with pytest.raises(ValueError, match="max_p95_latency_ms"):
        GateThresholds(max_p95_latency_ms=-10.0)
    with pytest.raises(ValueError, match="max_avg_latency_ms"):
        GateThresholds(max_avg_latency_ms=-1.0)

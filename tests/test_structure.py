from llmgate.evaluators import run_check
from llmgate.models import Case, CheckSpec, ProviderResponse


def test_contains_and_not_contains():
    case = Case(id="st1", prompt="p")
    resp = ProviderResponse(output="Refund within 30 days with receipt.")
    assert run_check(
        case, resp, CheckSpec("contains", {"values": ["30 days", "receipt"]})
    ).passed
    assert not run_check(
        case, resp, CheckSpec("contains", {"values": ["30 days", "warranty"]})
    ).passed
    assert run_check(
        case, resp, CheckSpec("not_contains", {"values": ["forbidden"]})
    ).passed
    assert not run_check(
        case, resp, CheckSpec("not_contains", {"values": ["receipt"]})
    ).passed


def test_regex_and_exact_match():
    case = Case(id="st2", prompt="p", expected_output="OK")
    resp = ProviderResponse(output="  ok  ")
    assert run_check(
        case, resp, CheckSpec("regex", {"pattern": r"^\s*ok\s*$", "flags": "i"})
    ).passed
    assert not run_check(case, resp, CheckSpec("exact_match")).passed
    assert run_check(
        case, resp, CheckSpec("exact_match", {"case_sensitive": False})
    ).passed


def test_json_valid_fenced_and_type_checks():
    case = Case(id="st3", prompt="p")
    fenced = ProviderResponse(output='```json\n{"team": "billing", "count": 2, "ok": true}\n```')
    assert run_check(
        case,
        fenced,
        CheckSpec(
            "json_valid",
            {"required_keys": ["team", "count"], "schema": {"team": "str", "count": "int"}},
        ),
    ).passed

    bool_as_int = ProviderResponse(output='{"count": true}')
    res = run_check(case, bool_as_int, CheckSpec("json_valid", {"schema": {"count": "int"}}))
    assert not res.passed


def test_word_latency_cost_and_token_budgets():
    case = Case(id="st4", prompt="p")
    resp = ProviderResponse(
        output="one two three",
        latency_ms=150.0,
        input_tokens=40,
        output_tokens=10,
        cost_usd=0.002,
    )
    assert run_check(case, resp, CheckSpec("max_words", {"limit": 3})).passed
    assert run_check(case, resp, CheckSpec("min_words", {"limit": 3})).passed
    assert not run_check(case, resp, CheckSpec("max_words", {"limit": 2})).passed
    assert run_check(case, resp, CheckSpec("max_latency_ms", {"limit": 200})).passed
    assert not run_check(case, resp, CheckSpec("max_cost_usd", {"limit": 0.001})).passed
    assert run_check(case, resp, CheckSpec("max_tokens", {"limit": 50})).passed


def test_contains_any_mode_and_validation_errors():
    import pytest

    case = Case(id="st5", prompt="p")
    resp = ProviderResponse(output="Refund within 30 days.")
    assert run_check(
        case, resp, CheckSpec("contains", {"values": ["30 days", "warranty"], "mode": "any"})
    ).passed

    with pytest.raises(ValueError, match="mode must be 'all' or 'any'"):
        run_check(case, resp, CheckSpec("contains", {"value": "30", "mode": "bad"}))

    with pytest.raises(ValueError, match="non-empty 'values'"):
        run_check(case, resp, CheckSpec("contains", {}))

    with pytest.raises(ValueError, match="Invalid regex pattern"):
        run_check(case, resp, CheckSpec("regex", {"pattern": "["}))


def test_structure_limit_and_null_schema_validation():
    import pytest

    case = Case(id="st6", prompt="p")
    resp = ProviderResponse(output='{"ok": true}')
    assert run_check(
        case, resp, CheckSpec("json_valid", {"required_keys": None, "schema": None})
    ).passed

    with pytest.raises(ValueError, match="requires a non-negative integer 'limit'"):
        run_check(case, resp, CheckSpec("max_words", {}))

    with pytest.raises(ValueError, match="must be >= 0"):
        run_check(case, resp, CheckSpec("max_tokens", {"limit": -5}))

    with pytest.raises(ValueError, match="must be finite and >= 0"):
        run_check(case, resp, CheckSpec("max_latency_ms", {"limit": float("nan")}))

    with pytest.raises(ValueError, match="cannot be a boolean"):
        run_check(case, resp, CheckSpec("min_words", {"limit": True}))


def test_structure_substring_validation_int_limits_and_multi_fenced_json():
    import pytest

    case = Case(id="st7", prompt="p")
    resp = ProviderResponse(output="Sample text")

    with pytest.raises(ValueError, match="'values' must be a list"):
        run_check(case, resp, CheckSpec("contains", {"values": "Sample"}))

    with pytest.raises(ValueError, match="'values' must be a list"):
        run_check(case, resp, CheckSpec("not_contains", {"values": "bad"}))

    with pytest.raises(ValueError, match="requires 'value' or non-empty 'values'"):
        run_check(case, resp, CheckSpec("contains", {"values": None, "value": None}))

    with pytest.raises(ValueError, match="must be a finite integer"):
        run_check(case, resp, CheckSpec("max_words", {"limit": float("inf")}))

    with pytest.raises(ValueError, match="must be a finite integer"):
        run_check(case, resp, CheckSpec("min_words", {"limit": 2.5}))

    with pytest.raises(ValueError, match="must be a non-negative integer"):
        run_check(case, resp, CheckSpec("max_tokens", {"limit": "not-an-int"}))

    with pytest.raises(ValueError, match="must be finite and >= 0"):
        run_check(case, resp, CheckSpec("max_cost_usd", {"limit": "bad"}))

    multi_fence = ProviderResponse(
        output=(
            "Notes:\n```text\nnot json here\n```\n"
            "Result:\n```json\n{\"status\": \"ok\", \"count\": 3}\n```"
        )
    )
    assert run_check(
        case,
        multi_fence,
        CheckSpec("json_valid", {"schema": {"status": "str", "count": "int"}}),
    ).passed

    with pytest.raises(ValueError, match="Unsupported json_valid schema type"):
        run_check(
            case,
            ProviderResponse(output='{"status": "ok"}'),
            CheckSpec("json_valid", {"schema": {"missing": "bogus_type"}}),
        )



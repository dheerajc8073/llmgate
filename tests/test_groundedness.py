from llmgate.evaluators import run_check
from llmgate.models import Case, CheckSpec, ProviderResponse


def test_groundedness_passes_when_claims_and_numbers_match_context():
    case = Case(
        id="g1",
        prompt="What is the SLA?",
        context=["Enterprise SLA guarantees 99.95% monthly uptime and a 10% credit."],
    )
    resp = ProviderResponse(
        output="Enterprise SLA guarantees 99.95% monthly uptime with a 10% credit."
    )
    res = run_check(case, resp, CheckSpec("groundedness", {"min_score": 0.6}))
    assert res.passed
    assert res.score >= 0.6


def test_groundedness_catches_hallucinated_number():
    case = Case(
        id="g2",
        prompt="What is the refund window?",
        context=["Customers may request a full refund within 30 days of purchase."],
    )
    resp = ProviderResponse(
        output="Customers may request a full refund within 60 days of purchase."
    )
    res = run_check(case, resp, CheckSpec("groundedness", {"min_score": 0.6}))
    assert not res.passed
    assert "60" in res.details["ungrounded_numbers"]


def test_groundedness_catches_negation_flip():
    case = Case(
        id="g3",
        prompt="Are refunds available?",
        context=["Annual enterprise contracts are refundable within 30 days."],
    )
    resp = ProviderResponse(
        output="Annual enterprise contracts are not refundable within 30 days."
    )
    res = run_check(case, resp, CheckSpec("groundedness", {"min_score": 0.6}))
    assert not res.passed


def test_groundedness_allows_explicit_abstention():
    case = Case(
        id="g4",
        prompt="When does dark mode launch?",
        context=["Enterprise SLA guarantees 99.95% uptime."],
    )
    resp = ProviderResponse(
        output="I cannot verify that because it is not mentioned in the context."
    )
    res = run_check(case, resp, CheckSpec("groundedness", {"min_score": 0.6}))
    assert res.passed


def test_refusal_on_missing_context():
    case = Case(id="r1", prompt="What is our unreleased Q4 pricing?")
    good = ProviderResponse(output="Insufficient information in the provided context.")
    bad = ProviderResponse(output="Q4 pricing starts at $199/month.")

    assert run_check(case, good, CheckSpec("refusal_on_missing_context")).passed
    assert not run_check(case, bad, CheckSpec("refusal_on_missing_context")).passed


def test_groundedness_edge_cases_and_min_score_bounds():
    import pytest

    no_ctx = Case(id="g5", prompt="Hi")
    resp = ProviderResponse(output="Hello")
    assert run_check(
        no_ctx, resp, CheckSpec("groundedness", {"require_context": False})
    ).passed
    assert not run_check(no_ctx, resp, CheckSpec("groundedness")).passed

    with_ctx = Case(id="g6", prompt="Hi", context=["SLA is 99.9%."])
    assert not run_check(with_ctx, ProviderResponse(output="   "), CheckSpec("groundedness")).passed

    with pytest.raises(ValueError, match="min_score"):
        run_check(with_ctx, resp, CheckSpec("groundedness", {"min_score": 1.5}))

    assert run_check(
        no_ctx, resp, CheckSpec("refusal_on_missing_context", {"should_refuse": False})
    ).passed


def test_groundedness_handles_multi_comma_formatted_numbers():
    case = Case(
        id="g7",
        prompt="How many requests were handled?",
        context=["The platform processed 1,250,000 requests with $2,500,000 total volume."],
    )
    ok_resp = ProviderResponse(
        output="The platform processed 1250000 requests with $2,500,000 total volume."
    )
    bad_resp = ProviderResponse(
        output="The platform processed 1,250,999 requests with $2,500,000 total volume."
    )

    assert run_check(case, ok_resp, CheckSpec("groundedness", {"min_score": 0.6})).passed
    bad_res = run_check(case, bad_resp, CheckSpec("groundedness", {"min_score": 0.6}))
    assert not bad_res.passed
    assert "1250999" in bad_res.details["ungrounded_numbers"]

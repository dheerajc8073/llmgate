import json
import xml.etree.ElementTree as ET

from llmgate import (
    CallableProvider,
    Case,
    CheckSpec,
    EvalReport,
    EvalSuite,
    GateThresholds,
    compare_reports,
    load_suite_config,
    run_suite,
)
from llmgate.reporters import to_junit_xml, to_markdown_summary


def test_load_suite_config_and_run_examples():
    cfg = load_suite_config("examples/rag_groundedness.yaml")
    report = run_suite(cfg)
    assert report.gate_passed
    assert report.summary.total == 3
    assert report.summary.passed == 3

    # Round-trip JSON serialization
    restored = EvalReport.from_dict(json.loads(report.to_json()))
    assert restored.summary.pass_rate == 1.0

    # JUnit XML & Markdown summary
    xml_str = to_junit_xml(report)
    root = ET.fromstring(xml_str)
    assert root.attrib["tests"] == "3"
    assert root.attrib["failures"] == "0"
    assert "PASS" in to_markdown_summary(report)


def test_gate_threshold_failure_and_tag_filtering():
    suite = EvalSuite(
        name="sdk-test",
        gate=GateThresholds(min_pass_rate=1.0),
        cases=[
            Case(
                id="a",
                prompt="p1",
                tags=["fast"],
                checks=[CheckSpec("contains", {"value": "ok"})],
            ),
            Case(
                id="b",
                prompt="p2",
                tags=["slow"],
                checks=[CheckSpec("contains", {"value": "nope"})],
            ),
        ],
    )
    provider = CallableProvider(lambda c: "ok")
    report = suite.run(provider)
    assert not report.gate_passed
    assert report.summary.passed == 1
    assert report.summary.failed == 1

    # Tag-filtered run on "fast" only
    from llmgate.config import SuiteConfig

    cfg = SuiteConfig(name="tag-test", cases=suite.cases, gate=GateThresholds(min_pass_rate=1.0))
    fast_report = run_suite(cfg, provider=provider, tags=["fast"])
    assert fast_report.gate_passed
    assert fast_report.summary.total == 1


def test_regression_comparison_catches_case_and_cost_regressions():
    base_suite = EvalSuite(
        name="reg",
        cases=[Case(id="c1", prompt="p", checks=[CheckSpec("contains", {"value": "ok"})])],
    )
    base_report = base_suite.run(CallableProvider(lambda c: "ok"))

    curr_report = base_suite.run(CallableProvider(lambda c: "bad"))
    reg = compare_reports(base_report, curr_report)
    assert not reg.passed
    assert reg.newly_failed_cases == ["c1"]
    assert reg.pass_rate_delta == -1.0


def test_regression_comparison_cost_latency_and_newly_passed():
    import pytest

    from llmgate.models import ProviderResponse

    suite = EvalSuite(
        name="reg-metrics",
        cases=[Case(id="c1", prompt="p", checks=[CheckSpec("contains", {"value": "ok"})])],
    )
    base_report = suite.run(
        CallableProvider(
            lambda c: ProviderResponse(output="bad", latency_ms=10.0, cost_usd=0.01)
        )
    )
    curr_report = suite.run(
        CallableProvider(
            lambda c: ProviderResponse(output="ok", latency_ms=30.0, cost_usd=0.02)
        )
    )
    reg = compare_reports(
        base_report,
        curr_report,
        max_cost_increase_pct=25.0,
        max_latency_increase_pct=50.0,
    )
    assert not reg.passed
    assert reg.newly_passed_cases == ["c1"]
    assert any("Total cost increased" in r for r in reg.reasons)
    assert any("p95 latency increased" in r for r in reg.reasons)

    with pytest.raises(ValueError, match="between 0.0 and 1.0"):
        compare_reports(base_report, curr_report, max_pass_rate_drop=-0.1)
    with pytest.raises(ValueError, match="between 0.0 and 1.0"):
        compare_reports(base_report, curr_report, max_pass_rate_drop=1.5)
    with pytest.raises(ValueError, match="between 0.0 and 1.0"):
        compare_reports(base_report, curr_report, max_pass_rate_drop=True)
    with pytest.raises(ValueError, match="non-negative"):
        compare_reports(base_report, curr_report, max_cost_increase_pct=float("nan"))
    with pytest.raises(ValueError, match="non-negative"):
        compare_reports(base_report, curr_report, max_latency_increase_pct=float("inf"))


def test_runner_workers_validation_parallel_order_and_gate_budgets():
    import pytest

    from llmgate.models import ProviderResponse

    suite = EvalSuite(
        name="parallel",
        gate=GateThresholds(max_total_cost_usd=0.005, max_avg_latency_ms=10.0),
        cases=[
            Case(id="c1", prompt="p1", checks=[CheckSpec("contains", {"value": "p1"})]),
            Case(id="c2", prompt="p2", checks=[CheckSpec("contains", {"value": "p2"})]),
            Case(id="c3", prompt="p3", checks=[CheckSpec("contains", {"value": "p3"})]),
        ],
    )
    provider = CallableProvider(
        lambda c: ProviderResponse(output=c.prompt, latency_ms=20.0, cost_usd=0.01)
    )
    with pytest.raises(ValueError, match="workers must be >= 1"):
        suite.run(provider, workers=0)
    with pytest.raises(ValueError, match="workers must be >= 1"):
        suite.run(provider, workers=True)

    report = suite.run(provider, workers=2)
    assert [r.case_id for r in report.results] == ["c1", "c2", "c3"]
    assert not report.gate_passed
    assert any("total_cost_usd" in f for f in report.gate_failures)
    assert any("avg_latency_ms" in f for f in report.gate_failures)


def test_eval_suite_run_tags_and_non_finite_metrics():
    from llmgate.models import ProviderResponse

    suite = EvalSuite(
        name="tagged",
        cases=[
            Case(
                id="t1",
                prompt="p1",
                tags=["smoke"],
                checks=[CheckSpec("contains", {"value": "p1"})],
            ),
            Case(
                id="t2",
                prompt="p2",
                tags=["slow"],
                checks=[CheckSpec("contains", {"value": "p2"})],
            ),
        ],
    )
    provider = CallableProvider(
        lambda c: ProviderResponse(output=c.prompt, latency_ms=float("nan"), cost_usd=float("inf"))
    )
    report = suite.run(provider, tags=["smoke"])
    assert [r.case_id for r in report.results] == ["t1"]
    assert report.summary.total_cost_usd == 0.0
    assert report.summary.avg_latency_ms == 0.0


def test_compare_reports_catches_sub_rounding_pass_rate_drop_and_non_finite():
    from dataclasses import replace

    suite = EvalSuite(
        name="precision",
        cases=[Case(id="c1", prompt="p", checks=[CheckSpec("contains", {"value": "ok"})])],
    )
    base = suite.run(CallableProvider(lambda c: "ok"))
    slightly_worse = replace(
        base,
        summary=replace(base.summary, pass_rate=0.99996),
    )
    reg = compare_reports(
        base,
        slightly_worse,
        max_pass_rate_drop=0.0,
        fail_on_case_regression=False,
    )
    assert not reg.passed
    assert any("Pass rate dropped" in r for r in reg.reasons)

    nan_report = replace(
        base,
        summary=replace(base.summary, pass_rate=float("nan")),
    )
    reg_nan = compare_reports(base, nan_report, fail_on_case_regression=False)
    assert not reg_nan.passed
    assert reg_nan.pass_rate_delta == 0.0

    nan_cost_report = replace(
        base,
        summary=replace(base.summary, total_cost_usd=float("nan")),
    )
    reg_cost = compare_reports(base, nan_cost_report, fail_on_case_regression=False)
    assert not reg_cost.passed
    assert any("Total cost" in r for r in reg_cost.reasons)

    inf_lat_report = replace(
        base,
        summary=replace(base.summary, p95_latency_ms=float("inf")),
    )
    reg_lat = compare_reports(base, inf_lat_report, fail_on_case_regression=False)
    assert not reg_lat.passed
    assert any("p95 latency" in r for r in reg_lat.reasons)


def test_evaluate_gate_fails_on_non_finite_metrics_and_sanitizes_case_results():
    import math

    from llmgate.models import ProviderResponse, SuiteSummary
    from llmgate.runner import evaluate_gate

    gate = GateThresholds(
        min_pass_rate=0.9,
        max_total_cost_usd=1.0,
        max_p95_latency_ms=100.0,
        max_avg_latency_ms=50.0,
    )
    nan_summary = SuiteSummary(
        total=1,
        passed=1,
        failed=0,
        pass_rate=float("nan"),
        total_cost_usd=float("nan"),
        total_tokens=10,
        avg_latency_ms=float("inf"),
        p95_latency_ms=float("nan"),
    )
    failures = evaluate_gate(nan_summary, gate)
    assert len(failures) == 4
    assert any("pass_rate is non-finite" in f for f in failures)
    assert any("total_cost_usd is non-finite" in f for f in failures)
    assert any("p95_latency_ms is non-finite" in f for f in failures)
    assert any("avg_latency_ms is non-finite" in f for f in failures)

    suite = EvalSuite(
        name="sanitize",
        cases=[Case(id="c1", prompt="p1", checks=[CheckSpec("contains", {"value": "ok"})])],
    )
    report = suite.run(
        CallableProvider(
            lambda c: ProviderResponse(
                output="ok",
                latency_ms=float("nan"),
                cost_usd=float("inf"),
                input_tokens=-5,
                output_tokens=-2,
            )
        )
    )
    case_res = report.results[0]
    assert math.isfinite(case_res.latency_ms) and case_res.latency_ms == 0.0
    assert math.isfinite(case_res.cost_usd) and case_res.cost_usd == 0.0
    assert case_res.input_tokens == 0
    assert case_res.output_tokens == 0
    parsed = json.loads(
        report.to_json(),
        parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)),
    )
    assert parsed["results"][0]["latency_ms"] == 0.0


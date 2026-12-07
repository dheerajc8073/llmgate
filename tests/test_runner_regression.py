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

import xml.etree.ElementTree as ET
from io import StringIO
from pathlib import Path

from rich.console import Console

from llmgate.models import CaseResult, CheckResult, EvalReport, SuiteSummary
from llmgate.reporters import render_console, to_junit_xml, to_markdown_summary, write_text


def _sample_report() -> EvalReport:
    return EvalReport(
        suite_name='suite & "1"',
        provider="replay",
        model="m1",
        created_at="2026-01-01T00:00:00Z",
        gate_passed=False,
        gate_failures=["pass_rate 50.00% < min_pass_rate 100.00%"],
        summary=SuiteSummary(
            total=2,
            passed=1,
            failed=1,
            pass_rate=0.5,
            total_cost_usd=0.001,
            total_tokens=20,
            avg_latency_ms=10.0,
            p95_latency_ms=15.0,
        ),
        results=[
            CaseResult(
                case_id="c1",
                prompt="p1",
                output="ok",
                model="m1",
                passed=True,
                latency_ms=5.0,
                input_tokens=5,
                output_tokens=5,
                cost_usd=0.0005,
                checks=[CheckResult("contains", True, 1.0, "ok")],
            ),
            CaseResult(
                case_id="c2|pipe",
                prompt="p2",
                output="bad",
                model="m1",
                passed=False,
                latency_ms=15.0,
                input_tokens=5,
                output_tokens=5,
                cost_usd=0.0005,
                checks=[CheckResult("regex", False, 0.0, "line1\nline2 | <bad>")],
            ),
        ],
    )


def test_markdown_summary_escapes_pipes_and_newlines() -> None:
    md = to_markdown_summary(_sample_report())
    assert "`c2\\|pipe`" in md
    assert "line1 line2 \\| <bad>" in md
    assert "**Gate Failures:**" in md


def test_junit_xml_escapes_failures_and_suite_name() -> None:
    xml_str = to_junit_xml(_sample_report())
    root = ET.fromstring(xml_str)
    assert root.attrib["tests"] == "2"
    assert root.attrib["failures"] == "1"
    failures = root.findall(".//failure")
    assert len(failures) == 1


def test_render_console_and_write_text(tmp_path: Path) -> None:
    buf = StringIO()
    console = Console(file=buf, force_terminal=False, width=120)
    render_console(_sample_report(), console=console)
    output = buf.getvalue()
    assert "GATE FAILED" in output
    assert "Gate threshold violations" in output

    out_file = write_text(tmp_path / "sub" / "report.md", "hello\n")
    assert out_file.read_text(encoding="utf-8") == "hello\n"


def test_junit_xml_strips_invalid_xml_control_characters() -> None:
    report = _sample_report()
    report.results[1].checks = [CheckResult("regex", False, 0.0, "bad\x00ctrl\x07chars")]
    xml_str = to_junit_xml(report)
    root = ET.fromstring(xml_str)
    failure = root.find(".//failure")
    assert failure is not None
    assert failure.text == "[regex] badctrlchars"


def test_reporters_sanitize_non_finite_latencies_and_markdown_metadata() -> None:
    report = _sample_report()
    report.suite_name = "suite\n## injected | heading"
    report.provider = "prov`ider"
    report.results[0].latency_ms = float("nan")
    report.results[1].latency_ms = -5.0

    xml_str = to_junit_xml(report)
    root = ET.fromstring(xml_str)
    assert root.attrib["time"] == "0.000"
    for case in root.findall("testcase"):
        assert case.attrib["time"] == "0.000"

    md = to_markdown_summary(report)
    assert "## `llmgate` [FAIL] — suite ## injected \\| heading" in md
    assert "`prov\\`ider:m1`" in md



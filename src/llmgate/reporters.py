"""Terminal, JSON, JUnit XML, and GitHub Markdown reporters."""

from __future__ import annotations

import math
import re
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from llmgate.models import EvalReport

_XML_INVALID_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _xml_safe(text: str) -> str:
    return _XML_INVALID_RE.sub("", text)


def _safe_latency_ms(value: float) -> float:
    return value if math.isfinite(value) and value >= 0.0 else 0.0


def render_console(report: EvalReport, console: Console | None = None) -> None:
    """Print an intuitive summary table and failure details to the terminal."""
    out = console or Console()
    s = report.summary
    status_style = "bold green" if report.gate_passed else "bold red"
    status_label = "GATE PASSED" if report.gate_passed else "GATE FAILED"

    out.print(
        Panel.fit(
            f"[{status_style}]{status_label}[/{status_style}]  |  "
            f"Suite: [bold]{report.suite_name}[/bold]  |  "
            f"Provider: [cyan]{report.provider}:{report.model}[/cyan]\n"
            f"Cases: {s.passed}/{s.total} passed ({s.pass_rate:.1%})  |  "
            f"Tokens: {s.total_tokens}  |  Cost: ${s.total_cost_usd:.5f}  |  "
            f"p95: {s.p95_latency_ms:.1f} ms",
            border_style="green" if report.gate_passed else "red",
        )
    )

    table = Table(show_header=True, header_style="bold")
    table.add_column("Case ID", style="cyan")
    table.add_column("Status")
    table.add_column("Checks")
    table.add_column("Latency", justify="right")
    table.add_column("Details")

    for res in report.results:
        badge = "[green]PASS[/green]" if res.passed else "[red]FAIL[/red]"
        passed_checks = sum(1 for c in res.checks if c.passed)
        failed_notes = [f"{c.check_type}: {c.reason}" for c in res.checks if not c.passed]
        detail_text = " | ".join(failed_notes) if failed_notes else "All checks passed"
        table.add_row(
            res.case_id,
            badge,
            f"{passed_checks}/{len(res.checks)}",
            f"{res.latency_ms:.1f} ms",
            detail_text,
        )

    out.print(table)

    if report.gate_failures:
        out.print("[bold red]Gate threshold violations:[/bold red]")
        for msg in report.gate_failures:
            out.print(f"  - {msg}")


def to_junit_xml(report: EvalReport) -> str:
    """Serialize EvalReport to JUnit XML for CI test reporting."""
    s = report.summary
    suite_attr = quoteattr(_xml_safe(report.suite_name))
    total_sec = sum(_safe_latency_ms(r.latency_ms) for r in report.results) / 1000.0
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        (
            f'<testsuite name={suite_attr} '
            f'tests="{s.total}" failures="{s.failed}" errors="0" '
            f'time="{total_sec:.3f}">'
        ),
    ]
    for res in report.results:
        sec = _safe_latency_ms(res.latency_ms) / 1000.0
        lines.append(
            f'  <testcase classname={suite_attr} '
            f'name={quoteattr(_xml_safe(res.case_id))} time="{sec:.3f}">'
        )
        if not res.passed:
            msgs = [f"[{c.check_type}] {c.reason}" for c in res.checks if not c.passed]
            raw_msg = _xml_safe("\n".join(msgs))
            lines.append(f"    <failure message={quoteattr(raw_msg)}>{escape(raw_msg)}</failure>")
        lines.append("  </testcase>")
    lines.append("</testsuite>")
    return "\n".join(lines) + "\n"


def _md_cell(text: str) -> str:
    return (
        text.replace("\r\n", " ")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("|", "\\|")
        .replace("`", "\\`")
    )


def to_markdown_summary(report: EvalReport) -> str:
    """Render a compact Markdown report suitable for GitHub Actions step summaries."""
    s = report.summary
    icon = "PASS" if report.gate_passed else "FAIL"
    lines = [
        f"## `llmgate` [{icon}] — {_md_cell(report.suite_name)}",
        "",
        (
            f"- **Provider / Model:** `{_md_cell(report.provider)}:{_md_cell(report.model)}`\n"
            f"- **Pass Rate:** {s.passed}/{s.total} ({s.pass_rate:.1%})\n"
            f"- **Total Tokens / Cost:** {s.total_tokens} tokens / `${s.total_cost_usd:.5f}`\n"
            f"- **Latency (avg / p95):** {s.avg_latency_ms:.1f} ms / {s.p95_latency_ms:.1f} ms"
        ),
        "",
        "| Case | Status | Checks | Notes |",
        "|------|--------|--------|-------|",
    ]
    for res in report.results:
        status = "PASS" if res.passed else "FAIL"
        passed_checks = sum(1 for c in res.checks if c.passed)
        failed_notes = "; ".join(f"{c.check_type}: {c.reason}" for c in res.checks if not c.passed)
        note = failed_notes or "OK"
        lines.append(
            f"| `{_md_cell(res.case_id)}` | {status} | "
            f"{passed_checks}/{len(res.checks)} | {_md_cell(note)} |"
        )

    if report.gate_failures:
        lines.append("")
        lines.append("**Gate Failures:**")
        for msg in report.gate_failures:
            lines.append(f"- {_md_cell(msg)}")
    return "\n".join(lines) + "\n"


def write_text(path: str | Path, content: str) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8", newline="\n")
    return target

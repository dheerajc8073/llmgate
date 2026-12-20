"""Regression comparison between a saved baseline report and a current run."""

from __future__ import annotations

import math
from dataclasses import dataclass, field

from llmgate.models import EvalReport


def _validate_threshold(value: float, *, name: str, max_value: float | None = None) -> float:
    if isinstance(value, bool) or not math.isfinite(value) or value < 0:
        bound = f"between 0.0 and {max_value}" if max_value is not None else "non-negative"
        raise ValueError(f"{name} must be {bound}")
    if max_value is not None and value > max_value:
        raise ValueError(f"{name} must be between 0.0 and {max_value}")
    return float(value)


@dataclass
class RegressionReport:
    """Outcome of comparing current EvalReport against a baseline EvalReport."""

    passed: bool
    reasons: list[str] = field(default_factory=list)
    newly_failed_cases: list[str] = field(default_factory=list)
    newly_passed_cases: list[str] = field(default_factory=list)
    pass_rate_delta: float = 0.0
    cost_delta_usd: float = 0.0
    p95_latency_delta_ms: float = 0.0


def compare_reports(
    baseline: EvalReport,
    current: EvalReport,
    *,
    max_pass_rate_drop: float = 0.0,
    max_cost_increase_pct: float | None = 25.0,
    max_latency_increase_pct: float | None = 50.0,
    fail_on_case_regression: bool = True,
) -> RegressionReport:
    """Compare current run against baseline and flag pass-rate, cost, or latency regressions."""
    _validate_threshold(max_pass_rate_drop, name="max_pass_rate_drop", max_value=1.0)
    if max_cost_increase_pct is not None:
        _validate_threshold(max_cost_increase_pct, name="max_cost_increase_pct")
    if max_latency_increase_pct is not None:
        _validate_threshold(max_latency_increase_pct, name="max_latency_increase_pct")

    base_by_id = {r.case_id: r for r in baseline.results}
    curr_by_id = {r.case_id: r for r in current.results}

    newly_failed: list[str] = []
    newly_passed: list[str] = []

    for cid, curr_case in curr_by_id.items():
        base_case = base_by_id.get(cid)
        if base_case is None:
            continue
        if base_case.passed and not curr_case.passed:
            newly_failed.append(cid)
        elif not base_case.passed and curr_case.passed:
            newly_passed.append(cid)

    raw_pass_delta = current.summary.pass_rate - baseline.summary.pass_rate
    raw_cost_delta = current.summary.total_cost_usd - baseline.summary.total_cost_usd
    raw_lat_delta = current.summary.p95_latency_ms - baseline.summary.p95_latency_ms
    pass_rate_delta = round(raw_pass_delta, 4) if math.isfinite(raw_pass_delta) else 0.0
    cost_delta = round(raw_cost_delta, 8) if math.isfinite(raw_cost_delta) else 0.0
    latency_delta = round(raw_lat_delta, 2) if math.isfinite(raw_lat_delta) else 0.0

    reasons: list[str] = []
    if fail_on_case_regression and newly_failed:
        reasons.append(f"Regressed case(s) (passed -> failed): {', '.join(newly_failed)}")

    if not math.isfinite(raw_pass_delta):
        reasons.append("Pass rate comparison produced non-finite delta")
    elif raw_pass_delta < -abs(max_pass_rate_drop) - 1e-12:
        reasons.append(
            f"Pass rate dropped by {-raw_pass_delta:.2%} "
            f"(allowed max drop: {max_pass_rate_drop:.2%})"
        )

    if max_cost_increase_pct is not None:
        if not math.isfinite(raw_cost_delta):
            reasons.append("Total cost comparison produced non-finite delta")
        elif baseline.summary.total_cost_usd > 0:
            cost_pct = (
                (current.summary.total_cost_usd - baseline.summary.total_cost_usd)
                / baseline.summary.total_cost_usd
            ) * 100.0
            if not math.isfinite(cost_pct) or cost_pct > max_cost_increase_pct:
                reasons.append(
                    f"Total cost increased by {cost_pct:.1f}% "
                    f"(max allowed: {max_cost_increase_pct:.1f}%)"
                )

    if max_latency_increase_pct is not None:
        if not math.isfinite(raw_lat_delta):
            reasons.append("p95 latency comparison produced non-finite delta")
        elif baseline.summary.p95_latency_ms > 0:
            lat_pct = (
                (current.summary.p95_latency_ms - baseline.summary.p95_latency_ms)
                / baseline.summary.p95_latency_ms
            ) * 100.0
            if not math.isfinite(lat_pct) or lat_pct > max_latency_increase_pct:
                reasons.append(
                    f"p95 latency increased by {lat_pct:.1f}% "
                    f"(max allowed: {max_latency_increase_pct:.1f}%)"
                )

    return RegressionReport(
        passed=not reasons,
        reasons=reasons,
        newly_failed_cases=newly_failed,
        newly_passed_cases=newly_passed,
        pass_rate_delta=pass_rate_delta,
        cost_delta_usd=cost_delta,
        p95_latency_delta_ms=latency_delta,
    )

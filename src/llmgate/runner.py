"""Evaluation suite execution engine and CI gate evaluator."""

from __future__ import annotations

import math
from concurrent.futures import ThreadPoolExecutor

from llmgate.config import SuiteConfig
from llmgate.evaluators import run_check
from llmgate.models import (
    Case,
    CaseResult,
    EvalReport,
    GateThresholds,
    SuiteSummary,
)
from llmgate.providers import Provider, build_provider


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (len(sorted_values) - 1) * pct
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return sorted_values[low]
    weight = rank - low
    return sorted_values[low] * (1.0 - weight) + sorted_values[high] * weight


def _finite_non_neg(value: float) -> float:
    return value if math.isfinite(value) and value >= 0.0 else 0.0


def _nonneg_int(value: int) -> int:
    return max(0, value) if isinstance(value, int) and not isinstance(value, bool) else 0


def _evaluate_case(case: Case, provider: Provider) -> CaseResult:
    response = provider.generate(case)
    check_results = [run_check(case, response, spec) for spec in case.checks]
    passed = all(c.passed for c in check_results)
    return CaseResult(
        case_id=case.id,
        prompt=case.prompt,
        output=response.output,
        model=response.model,
        passed=passed,
        latency_ms=_finite_non_neg(response.latency_ms),
        input_tokens=_nonneg_int(response.input_tokens),
        output_tokens=_nonneg_int(response.output_tokens),
        cost_usd=_finite_non_neg(response.cost_usd),
        checks=check_results,
        tags=list(case.tags),
    )


def evaluate_gate(summary: SuiteSummary, gate: GateThresholds) -> list[str]:
    """Return human-readable gate failure messages; empty list means gate passed."""
    failures: list[str] = []
    if not math.isfinite(summary.pass_rate):
        failures.append("pass_rate is non-finite")
    elif summary.pass_rate < gate.min_pass_rate:
        failures.append(
            f"pass_rate {summary.pass_rate:.2%} < min_pass_rate {gate.min_pass_rate:.2%}"
        )
    if gate.max_total_cost_usd is not None:
        if not math.isfinite(summary.total_cost_usd):
            failures.append("total_cost_usd is non-finite")
        elif summary.total_cost_usd > gate.max_total_cost_usd:
            failures.append(
                f"total_cost_usd ${summary.total_cost_usd:.6f} > max ${gate.max_total_cost_usd:.6f}"
            )
    if gate.max_p95_latency_ms is not None:
        if not math.isfinite(summary.p95_latency_ms):
            failures.append("p95_latency_ms is non-finite")
        elif summary.p95_latency_ms > gate.max_p95_latency_ms:
            failures.append(
                f"p95_latency_ms {summary.p95_latency_ms:.1f} > max {gate.max_p95_latency_ms:.1f}"
            )
    if gate.max_avg_latency_ms is not None:
        if not math.isfinite(summary.avg_latency_ms):
            failures.append("avg_latency_ms is non-finite")
        elif summary.avg_latency_ms > gate.max_avg_latency_ms:
            failures.append(
                f"avg_latency_ms {summary.avg_latency_ms:.1f} > max {gate.max_avg_latency_ms:.1f}"
            )
    return failures


def run_suite(
    suite: SuiteConfig,
    *,
    provider: Provider | None = None,
    tags: list[str] | None = None,
    workers: int = 1,
) -> EvalReport:
    """Execute all (optionally tag-filtered) cases in a suite and compute the report."""
    if isinstance(workers, bool) or not isinstance(workers, int) or workers < 1:
        raise ValueError(f"workers must be >= 1, got {workers}")

    active_provider = provider or build_provider(
        suite.provider,
        model=suite.model,
        base_url=suite.base_url,
        api_key_env=suite.api_key_env,
        responses_file=suite.responses_file,
    )

    tag_filter = {t.strip() for t in (tags or []) if t.strip()}
    selected_cases = (
        [c for c in suite.cases if tag_filter & set(c.tags)]
        if tag_filter
        else list(suite.cases)
    )

    if workers > 1 and len(selected_cases) > 1:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(lambda c: _evaluate_case(c, active_provider), selected_cases))
    else:
        results = [_evaluate_case(c, active_provider) for c in selected_cases]

    total = len(results)
    passed_count = sum(1 for r in results if r.passed)
    failed_count = total - passed_count
    pass_rate = (passed_count / total) if total else 1.0
    total_cost = round(sum(_finite_non_neg(r.cost_usd) for r in results), 8)
    total_tokens = sum(max(0, r.input_tokens) + max(0, r.output_tokens) for r in results)
    latencies = sorted(_finite_non_neg(r.latency_ms) for r in results)
    avg_latency = round(sum(latencies) / total, 2) if total else 0.0
    p95_latency = round(_percentile(latencies, 0.95), 2) if total else 0.0

    summary = SuiteSummary(
        total=total,
        passed=passed_count,
        failed=failed_count,
        pass_rate=round(pass_rate, 4),
        total_cost_usd=total_cost,
        total_tokens=total_tokens,
        avg_latency_ms=avg_latency,
        p95_latency_ms=p95_latency,
    )
    gate_failures = evaluate_gate(summary, suite.gate)
    return EvalReport(
        suite_name=suite.name,
        provider=active_provider.name,
        model=active_provider.model,
        created_at=EvalReport.now_iso(),
        gate_passed=not gate_failures,
        gate_failures=gate_failures,
        summary=summary,
        results=results,
    )


class EvalSuite:
    """Ergonomic Python SDK wrapper for building and running evaluation suites."""

    def __init__(
        self,
        name: str = "sdk-suite",
        *,
        cases: list[Case] | None = None,
        gate: GateThresholds | None = None,
    ) -> None:
        self.name = name
        self.cases: list[Case] = list(cases or [])
        self.gate = gate or GateThresholds()

    def add_case(self, case: Case) -> EvalSuite:
        self.cases.append(case)
        return self

    def run(
        self,
        provider: Provider,
        *,
        tags: list[str] | None = None,
        workers: int = 1,
    ) -> EvalReport:
        cfg = SuiteConfig(
            name=self.name,
            provider=provider.name,
            model=provider.model,
            gate=self.gate,
            cases=self.cases,
        )
        return run_suite(cfg, provider=provider, tags=tags, workers=workers)

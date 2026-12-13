"""Core data models for llmgate evaluation suites, cases, and reports."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class CheckSpec:
    """Configuration for a single assertion/guardrail check."""

    type: str
    params: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_raw(cls, raw: str | dict[str, Any]) -> CheckSpec:
        """Parse a check specification from a string name or mapping."""
        if isinstance(raw, str):
            check_type = raw.strip()
            if not check_type:
                raise ValueError("Check specification type cannot be empty")
            return cls(type=check_type, params={})
        if not isinstance(raw, dict) or "type" not in raw:
            raise ValueError(f"Invalid check specification: {raw!r}")
        check_type = str(raw["type"]).strip()
        if not check_type:
            raise ValueError("Check specification type cannot be empty")
        params = {k: v for k, v in raw.items() if k != "type"}
        if "params" in params and isinstance(params["params"], dict) and len(params) == 1:
            params = dict(params["params"])
        return cls(type=check_type, params=params)


@dataclass
class Case:
    """Single evaluation test case."""

    id: str
    prompt: str
    context: list[str] = field(default_factory=list)
    system_prompt: str | None = None
    expected_output: str | None = None
    checks: list[CheckSpec] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any], index: int = 0) -> Case:
        """Build a Case from a JSON/YAML dictionary."""
        raw_context = data.get("context", [])
        if isinstance(raw_context, str):
            context = [raw_context] if raw_context.strip() else []
        elif isinstance(raw_context, list):
            context = [str(item) for item in raw_context if str(item).strip()]
        else:
            raise ValueError(f"Case {data.get('id', index)}: context must be string or list")

        raw_checks = data.get("checks", [])
        if raw_checks is None:
            raw_checks = []
        if not isinstance(raw_checks, list):
            raise ValueError(f"Case {data.get('id', index)}: checks must be a list")
        checks = [CheckSpec.from_raw(c) for c in raw_checks]

        raw_tags = data.get("tags", [])
        if raw_tags is None:
            raw_tags = []
        if not isinstance(raw_tags, list):
            raise ValueError(f"Case {data.get('id', index)}: tags must be a list")

        raw_metadata = data.get("metadata", {})
        if raw_metadata is None:
            raw_metadata = {}
        if not isinstance(raw_metadata, dict):
            raise ValueError(f"Case {data.get('id', index)}: metadata must be a mapping")

        return cls(
            id=str(data.get("id") or f"case-{index + 1}"),
            prompt=str(data.get("prompt", "")),
            context=context,
            system_prompt=data.get("system_prompt"),
            expected_output=data.get("expected_output"),
            checks=checks,
            tags=[str(t) for t in raw_tags],
            metadata=dict(raw_metadata),
        )


@dataclass
class ProviderResponse:
    """Normalized response returned by any LLM or replay provider."""

    output: str
    model: str = "unknown"
    latency_ms: float = 0.0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


@dataclass
class CheckResult:
    """Outcome of a single evaluator check on a case."""

    check_type: str
    passed: bool
    score: float
    reason: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class CaseResult:
    """Outcome of running all configured checks for one case."""

    case_id: str
    prompt: str
    output: str
    model: str
    passed: bool
    latency_ms: float
    input_tokens: int
    output_tokens: int
    cost_usd: float
    checks: list[CheckResult] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)


@dataclass
class SuiteSummary:
    """Aggregate metrics across all cases in a run."""

    total: int
    passed: int
    failed: int
    pass_rate: float
    total_cost_usd: float
    total_tokens: int
    avg_latency_ms: float
    p95_latency_ms: float


@dataclass
class GateThresholds:
    """CI pass/fail thresholds for an evaluation suite."""

    min_pass_rate: float = 1.0
    max_total_cost_usd: float | None = None
    max_p95_latency_ms: float | None = None
    max_avg_latency_ms: float | None = None

    def __post_init__(self) -> None:
        if not (0.0 <= self.min_pass_rate <= 1.0):
            raise ValueError(
                f"min_pass_rate must be between 0.0 and 1.0, got {self.min_pass_rate}"
            )
        for field_name in ("max_total_cost_usd", "max_p95_latency_ms", "max_avg_latency_ms"):
            val = getattr(self, field_name)
            if val is not None and val < 0.0:
                raise ValueError(f"{field_name} must be non-negative, got {val}")


@dataclass
class EvalReport:
    """Complete evaluation run report, serializable to JSON."""

    suite_name: str
    provider: str
    model: str
    created_at: str
    gate_passed: bool
    gate_failures: list[str]
    summary: SuiteSummary
    results: list[CaseResult]

    @classmethod
    def now_iso(cls) -> str:
        return datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EvalReport:
        required = ("summary", "suite_name", "provider", "model", "created_at", "gate_passed")
        missing = [k for k in required if k not in data]
        if missing:
            raise ValueError(f"EvalReport missing required field(s): {', '.join(missing)}")
        summary_data = data["summary"]
        results = [
            CaseResult(
                case_id=r["case_id"],
                prompt=r["prompt"],
                output=r["output"],
                model=r["model"],
                passed=bool(r["passed"]),
                latency_ms=float(r["latency_ms"]),
                input_tokens=int(r["input_tokens"]),
                output_tokens=int(r["output_tokens"]),
                cost_usd=float(r["cost_usd"]),
                tags=list(r.get("tags", [])),
                checks=[
                    CheckResult(
                        check_type=c["check_type"],
                        passed=bool(c["passed"]),
                        score=float(c["score"]),
                        reason=str(c["reason"]),
                        details=dict(c.get("details", {})),
                    )
                    for c in r.get("checks", [])
                ],
            )
            for r in data.get("results", [])
        ]
        return cls(
            suite_name=data["suite_name"],
            provider=data["provider"],
            model=data["model"],
            created_at=data["created_at"],
            gate_passed=bool(data["gate_passed"]),
            gate_failures=list(data.get("gate_failures", [])),
            summary=SuiteSummary(
                total=int(summary_data["total"]),
                passed=int(summary_data["passed"]),
                failed=int(summary_data["failed"]),
                pass_rate=float(summary_data["pass_rate"]),
                total_cost_usd=float(summary_data["total_cost_usd"]),
                total_tokens=int(summary_data["total_tokens"]),
                avg_latency_ms=float(summary_data["avg_latency_ms"]),
                p95_latency_ms=float(summary_data["p95_latency_ms"]),
            ),
            results=results,
        )

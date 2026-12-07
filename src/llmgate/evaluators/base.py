"""Base evaluator protocol and central check registry."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from llmgate.models import Case, CheckResult, CheckSpec, ProviderResponse

EvaluatorFn = Callable[[Case, ProviderResponse, dict[str, Any]], CheckResult]

_REGISTRY: dict[str, EvaluatorFn] = {}


def register_evaluator(name: str) -> Callable[[EvaluatorFn], EvaluatorFn]:
    """Decorator registering an evaluator function under a canonical check name."""

    def decorator(fn: EvaluatorFn) -> EvaluatorFn:
        _REGISTRY[name] = fn
        return fn

    return decorator


def get_evaluator(name: str) -> EvaluatorFn:
    """Look up a registered evaluator by name."""
    if name not in _REGISTRY:
        available = ", ".join(sorted(_REGISTRY))
        raise KeyError(f"Unknown check '{name}'. Available checks: {available}")
    return _REGISTRY[name]


def list_evaluators() -> list[str]:
    """Return sorted list of registered check names."""
    return sorted(_REGISTRY)


def run_check(case: Case, response: ProviderResponse, spec: CheckSpec) -> CheckResult:
    """Execute one CheckSpec against a case and provider response."""
    evaluator = get_evaluator(spec.type)
    return evaluator(case, response, spec.params)

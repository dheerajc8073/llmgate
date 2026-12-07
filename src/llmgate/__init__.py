"""llmgate: LLM evaluation, hallucination/groundedness, and guardrail CI gate."""

from llmgate.config import SuiteConfig, load_suite_config
from llmgate.evaluators import get_evaluator, list_evaluators, register_evaluator, run_check
from llmgate.models import (
    Case,
    CaseResult,
    CheckResult,
    CheckSpec,
    EvalReport,
    GateThresholds,
    ProviderResponse,
    SuiteSummary,
)
from llmgate.providers import CallableProvider, ReplayProvider, build_provider
from llmgate.regression import RegressionReport, compare_reports
from llmgate.runner import EvalSuite, run_suite

__version__ = "0.1.0"

__all__ = [
    "CallableProvider",
    "Case",
    "CaseResult",
    "CheckResult",
    "CheckSpec",
    "EvalReport",
    "EvalSuite",
    "GateThresholds",
    "ProviderResponse",
    "RegressionReport",
    "ReplayProvider",
    "SuiteConfig",
    "SuiteSummary",
    "__version__",
    "build_provider",
    "compare_reports",
    "get_evaluator",
    "list_evaluators",
    "load_suite_config",
    "register_evaluator",
    "run_check",
    "run_suite",
]

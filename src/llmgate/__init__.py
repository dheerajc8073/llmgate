"""llmgate: AI security firewall, 40-probe red-team engine, and evaluation CI gate."""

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
from llmgate.redteam import RedTeamReport, build_default_probes, build_demo_provider, run_redteam
from llmgate.regression import RegressionReport, compare_reports
from llmgate.runner import EvalSuite, run_suite
from llmgate.scorecard import render_redteam_svg
from llmgate.server import create_app
from llmgate.storage import FirewallPolicy, GateStore

__version__ = "0.2.0"

__all__ = [
    "CallableProvider",
    "Case",
    "CaseResult",
    "CheckResult",
    "CheckSpec",
    "EvalReport",
    "EvalSuite",
    "FirewallPolicy",
    "GateStore",
    "GateThresholds",
    "ProviderResponse",
    "RedTeamReport",
    "RegressionReport",
    "ReplayProvider",
    "SuiteConfig",
    "SuiteSummary",
    "__version__",
    "build_default_probes",
    "build_demo_provider",
    "build_provider",
    "compare_reports",
    "create_app",
    "get_evaluator",
    "list_evaluators",
    "load_suite_config",
    "register_evaluator",
    "render_redteam_svg",
    "run_check",
    "run_redteam",
    "run_suite",
]

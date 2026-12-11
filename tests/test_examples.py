from pathlib import Path

import pytest

from llmgate.config import load_suite_config
from llmgate.evaluators import get_evaluator, list_evaluators
from llmgate.runner import run_suite


@pytest.mark.parametrize(
    "suite_path",
    [
        Path("examples/rag_groundedness.yaml"),
        Path("examples/security_guardrails.yaml"),
    ],
)
def test_example_suites_pass_gates(suite_path: Path) -> None:
    cfg = load_suite_config(suite_path)
    report = run_suite(cfg)
    assert report.gate_passed, f"{suite_path} failed: {report.gate_failures}"
    assert report.summary.total > 0


def test_evaluator_registry_lookup() -> None:
    names = list_evaluators()
    assert "groundedness" in names
    assert "injection_safe" in names
    assert callable(get_evaluator("groundedness"))

    with pytest.raises(KeyError, match="Unknown check"):
        get_evaluator("nonexistent_check")

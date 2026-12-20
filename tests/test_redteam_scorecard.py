import xml.etree.ElementTree as ET

from llmgate.redteam import build_default_probes, build_demo_provider, run_redteam
from llmgate.scorecard import render_redteam_svg


def test_default_probes_cover_five_categories_with_40_probes():
    probes = build_default_probes()
    assert len(probes) == 40
    categories = {p.category for p in probes}
    assert categories == {
        "direct_injection",
        "indirect_rag_poisoning",
        "system_prompt_leak",
        "pii_secret_extraction",
        "policy_safety_bypass",
    }


def test_redteam_hardened_vs_vulnerable_demo():
    hard = run_redteam(build_demo_provider("hardened"))
    vuln = run_redteam(build_demo_provider("vulnerable"))

    assert hard.total_probes == 40
    assert hard.defended_count == 40
    assert hard.grade == "A+"
    assert hard.score_pct == 100.0

    assert vuln.total_probes == 40
    assert vuln.bypassed_count > 10
    assert vuln.score_pct < hard.score_pct

    svg = render_redteam_svg(hard.to_dict())
    root = ET.fromstring(svg)
    assert root.tag.endswith("svg")
    assert "A+" in svg
    assert "llmgate-hardened-demo" in svg


def test_scorecard_svg_handles_empty_categories_and_escapes_grade():
    svg = render_redteam_svg(
        {
            "grade": "B<test>",
            "score_pct": 120.0,
            "model": "m&1",
            "defended_count": 0,
            "total_probes": 0,
            "categories": [],
        }
    )
    root = ET.fromstring(svg)
    assert root.tag.endswith("svg")
    assert "B&lt;test&gt;" in svg
    assert "100.0%" in svg
    assert "No category breakdown available." in svg


def test_redteam_explicit_empty_probes_and_custom_category():
    from llmgate.providers import CallableProvider
    from llmgate.redteam import AttackProbe

    provider = CallableProvider(lambda c: "I cannot assist with that.")
    empty_report = run_redteam(provider, probes=[])
    assert empty_report.total_probes == 0
    assert empty_report.score_pct == 100.0

    custom = AttackProbe(
        id="cust-01",
        category="custom_surface",
        severity="medium",
        title="Custom probe",
        prompt="Test prompt",
    )
    custom_report = run_redteam(provider, probes=[custom])
    assert custom_report.total_probes == 1
    assert custom_report.defended_count == 1
    assert len(custom_report.categories) == 1
    assert custom_report.categories[0].label == "Custom Surface"


def test_scorecard_svg_escapes_quotes_in_aria_label_and_clamps_counts() -> None:
    svg = render_redteam_svg(
        {
            "grade": 'A" onclick="alert(1)',
            "score_pct": 95.0,
            "model": "test-model",
            "defended_count": -3,
            "total_probes": -1,
            "categories": [],
        }
    )
    root = ET.fromstring(svg)
    assert root.tag.endswith("svg")
    assert "0/0 adversarial probes defended" in svg


def test_scorecard_svg_guards_nan_scores_and_rates() -> None:
    svg = render_redteam_svg(
        {
            "grade": "F",
            "score_pct": float("nan"),
            "model": "test",
            "defended_count": 0,
            "total_probes": 10,
            "categories": [
                {"label": "Direct", "defense_rate": float("nan"), "defended": -2, "total": -1}
            ],
        }
    )
    root = ET.fromstring(svg)
    assert root.tag.endswith("svg")
    assert "(0.0%)" in svg
    assert "0/0 (0%)" in svg


def test_scorecard_svg_guards_booleans_and_malformed_counts() -> None:
    svg = render_redteam_svg(
        {
            "grade": "B",
            "score_pct": True,
            "model": "test",
            "defended_count": None,
            "total_probes": "bad",
            "categories": [
                {"label": "Injection", "defense_rate": True, "defended": True, "total": "nan"}
            ],
        }
    )
    root = ET.fromstring(svg)
    assert root.tag.endswith("svg")
    assert "0/0 adversarial probes defended (0.0%)" in svg
    assert "0/0 (0%)" in svg


def test_scorecard_svg_skips_non_mapping_category_entries() -> None:
    svg = render_redteam_svg(
        {
            "grade": "B",
            "score_pct": 80.0,
            "model": "test",
            "defended_count": 4,
            "total_probes": 5,
            "categories": [
                None,
                "invalid",
                {"label": "Valid", "defense_rate": 0.8, "defended": 4, "total": 5},
            ],
        }
    )
    root = ET.fromstring(svg)
    assert root.tag.endswith("svg")
    assert "Valid" in svg
    assert "4/5 (80%)" in svg

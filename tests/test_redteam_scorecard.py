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

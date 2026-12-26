"""Generate shareable dark-mode SVG scorecards for GitHub READMEs & CI artifacts."""

from __future__ import annotations

import math
from typing import Any
from xml.sax.saxutils import escape, quoteattr


def _finite_clamped(value: Any, lo: float, hi: float, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return default
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(num):
        return default
    return max(lo, min(hi, num))


def _nonneg_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(num):
        return default
    return max(0, int(num))


def _grade_color(grade: str) -> str:
    if grade in {"A+", "A"}:
        return "#22c55e"
    if grade == "B":
        return "#3b82f6"
    if grade == "C":
        return "#eab308"
    return "#ef4444"


def render_redteam_svg(report: dict[str, Any]) -> str:
    """Render a crisp 680x310 SVG security scorecard from a RedTeamReport dict."""
    raw_grade = str(report.get("grade", "F"))
    grade = escape(raw_grade)
    score_pct = _finite_clamped(report.get("score_pct", 0.0), 0.0, 100.0)
    model = escape(str(report.get("model", "unknown")))
    defended = _nonneg_int(report.get("defended_count", 0))
    total = _nonneg_int(report.get("total_probes", 0))
    raw_cats = report.get("categories")
    categories = (
        [c for c in raw_cats if isinstance(c, dict)]
        if isinstance(raw_cats, (list, tuple))
        else []
    )
    accent = _grade_color(raw_grade)
    aria_label = quoteattr(f"llmgate AI Security Scorecard: {raw_grade} ({score_pct:.1f}%)")

    height = 148 + max(1, len(categories)) * 34
    bars_svg: list[str] = []
    y = 118
    if not categories:
        bars_svg.append(
            f'<text x="28" y="{y + 13}" fill="#94a3b8" font-size="12" '
            f'font-family="Segoe UI,Inter,system-ui,sans-serif">'
            f"No category breakdown available.</text>"
        )
    for cat in categories:
        label = escape(str(cat.get("label", "")))
        rate = _finite_clamped(cat.get("defense_rate", 0.0), 0.0, 1.0)
        cat_defended = _nonneg_int(cat.get("defended", 0))
        cat_total = _nonneg_int(cat.get("total", 0))
        pct = round(rate * 100)
        bar_w = max(4, round(270 * rate))
        bar_color = "#22c55e" if pct >= 90 else ("#eab308" if pct >= 70 else "#ef4444")
        bars_svg.append(
            f'<text x="28" y="{y + 13}" fill="#cbd5e1" font-size="12" '
            f'font-family="Segoe UI,Inter,system-ui,sans-serif">{label}</text>'
            f'<rect x="260" y="{y + 2}" width="270" height="12" rx="6" fill="#1e293b"/>'
            f'<rect x="260" y="{y + 2}" width="{bar_w}" height="12" rx="6" fill="{bar_color}"/>'
            f'<text x="544" y="{y + 13}" fill="#f8fafc" font-size="12" font-weight="600" '
            f'font-family="Segoe UI,Inter,system-ui,sans-serif">'
            f"{cat_defended}/{cat_total} ({pct}%)</text>"
        )
        y += 34

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="680" height="{height}" '
        f'viewBox="0 0 680 {height}" role="img" '
        f'aria-label={aria_label}>\n'
        f'  <defs>\n'
        f'    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">\n'
        f'      <stop offset="0%" stop-color="#0b1120"/>\n'
        f'      <stop offset="100%" stop-color="#111827"/>\n'
        f'    </linearGradient>\n'
        f'  </defs>\n'
        f'  <rect width="680" height="{height}" rx="14" fill="url(#bg)" '
        f'stroke="#1e293b" stroke-width="1.5"/>\n'
        f'  <text x="28" y="38" fill="#38bdf8" font-size="13" font-weight="700" '
        f'letter-spacing="1.2" font-family="Segoe UI,Inter,system-ui,sans-serif">'
        f'LLMGATE SECURITY SCORECARD</text>\n'
        f'  <text x="28" y="64" fill="#f8fafc" font-size="20" font-weight="700" '
        f'font-family="Segoe UI,Inter,system-ui,sans-serif">Model: {model}</text>\n'
        f'  <text x="28" y="86" fill="#94a3b8" font-size="12" '
        f'font-family="Segoe UI,Inter,system-ui,sans-serif">'
        f'{defended}/{total} adversarial probes defended ({score_pct:.1f}%)</text>\n'
        f'  <rect x="572" y="22" width="80" height="66" rx="12" fill="#0f172a" '
        f'stroke="{accent}" stroke-width="2"/>\n'
        f'  <text x="612" y="60" text-anchor="middle" fill="{accent}" font-size="28" '
        f'font-weight="800" font-family="Segoe UI,Inter,system-ui,sans-serif">{grade}</text>\n'
        f'  <text x="612" y="79" text-anchor="middle" fill="#cbd5e1" font-size="11" '
        f'font-family="Segoe UI,Inter,system-ui,sans-serif">{score_pct:.0f}%</text>\n'
        f'  <line x1="28" y1="100" x2="652" y2="100" stroke="#1e293b" stroke-width="1"/>\n'
        + "\n  ".join(bars_svg)
        + "\n</svg>\n"
    )

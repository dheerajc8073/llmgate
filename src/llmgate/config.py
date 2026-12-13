"""YAML/JSONL suite configuration loader."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from llmgate.models import Case, CheckSpec, GateThresholds


@dataclass
class SuiteConfig:
    """Parsed evaluation suite definition."""

    name: str
    provider: str = "replay"
    model: str = "replay-fixture"
    base_url: str | None = None
    api_key_env: str | None = None
    responses_file: str | None = None
    system_prompt: str | None = None
    default_checks: list[CheckSpec] = field(default_factory=list)
    gate: GateThresholds = field(default_factory=GateThresholds)
    cases: list[Case] = field(default_factory=list)


def _load_cases_file(path: Path) -> list[dict[str, Any]]:
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".jsonl":
        items: list[dict[str, Any]] = []
        for lineno, line in enumerate(raw.splitlines(), start=1):
            line = line.strip()
            if line:
                parsed = json.loads(line)
                if not isinstance(parsed, dict):
                    raise ValueError(f"Case on line {lineno} of {path} must be a JSON object")
                items.append(parsed)
        return items
    data = yaml.safe_load(raw)
    if data is None:
        return []
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get("cases"), list):
        return data["cases"]
    raise ValueError(f"Unsupported cases file format: {path}")


def _resolve_relative(base_dir: Path, raw_path: str | None) -> str | None:
    if not raw_path:
        return None
    p = Path(raw_path)
    return str(p if p.is_absolute() else (base_dir / p).resolve())


def load_suite_config(path: str | Path) -> SuiteConfig:
    """Load a SuiteConfig from a YAML or JSON suite file."""
    cfg_path = Path(path).resolve()
    if not cfg_path.is_file():
        raise FileNotFoundError(f"Suite config file not found: {cfg_path}")
    raw_text = cfg_path.read_text(encoding="utf-8")
    data = (
        json.loads(raw_text)
        if cfg_path.suffix.lower() == ".json"
        else yaml.safe_load(raw_text)
    )
    if not isinstance(data, dict):
        raise ValueError(f"Suite config must be a mapping: {cfg_path}")

    base_dir = cfg_path.parent
    provider_cfg = data.get("provider", {})
    if isinstance(provider_cfg, str):
        provider_name = provider_cfg
        model = str(data.get("model", "replay-fixture"))
        base_url = data.get("base_url")
        api_key_env = data.get("api_key_env")
        responses_file = _resolve_relative(base_dir, data.get("responses_file"))
    elif isinstance(provider_cfg, dict):
        provider_name = str(provider_cfg.get("name", "replay"))
        model = str(provider_cfg.get("model", data.get("model", "replay-fixture")))
        base_url = provider_cfg.get("base_url", data.get("base_url"))
        api_key_env = provider_cfg.get("api_key_env", data.get("api_key_env"))
        responses_file = _resolve_relative(
            base_dir, provider_cfg.get("responses_file", data.get("responses_file"))
        )
    else:
        raise ValueError("provider must be a string or mapping")

    raw_default_checks = data.get("default_checks") or []
    if not isinstance(raw_default_checks, list):
        raise ValueError("default_checks must be a list")
    default_checks = [CheckSpec.from_raw(c) for c in raw_default_checks]

    gate_raw = data.get("gate") or {}
    if not isinstance(gate_raw, dict):
        raise ValueError("gate must be a mapping")
    min_pass_rate = float(gate_raw.get("min_pass_rate", 1.0))
    if not (0.0 <= min_pass_rate <= 1.0):
        raise ValueError(f"gate.min_pass_rate must be between 0.0 and 1.0, got {min_pass_rate}")
    max_total_cost_usd = (
        float(gate_raw["max_total_cost_usd"])
        if gate_raw.get("max_total_cost_usd") is not None
        else None
    )
    if max_total_cost_usd is not None and max_total_cost_usd < 0.0:
        raise ValueError(f"gate.max_total_cost_usd must be non-negative, got {max_total_cost_usd}")
    max_p95_latency_ms = (
        float(gate_raw["max_p95_latency_ms"])
        if gate_raw.get("max_p95_latency_ms") is not None
        else None
    )
    if max_p95_latency_ms is not None and max_p95_latency_ms < 0.0:
        raise ValueError(f"gate.max_p95_latency_ms must be non-negative, got {max_p95_latency_ms}")
    max_avg_latency_ms = (
        float(gate_raw["max_avg_latency_ms"])
        if gate_raw.get("max_avg_latency_ms") is not None
        else None
    )
    if max_avg_latency_ms is not None and max_avg_latency_ms < 0.0:
        raise ValueError(f"gate.max_avg_latency_ms must be non-negative, got {max_avg_latency_ms}")
    gate = GateThresholds(
        min_pass_rate=min_pass_rate,
        max_total_cost_usd=max_total_cost_usd,
        max_p95_latency_ms=max_p95_latency_ms,
        max_avg_latency_ms=max_avg_latency_ms,
    )

    raw_cases: list[dict[str, Any]] = []
    if data.get("cases_file"):
        cases_path = Path(_resolve_relative(base_dir, str(data["cases_file"])) or "")
        if not cases_path.is_file():
            raise FileNotFoundError(f"Cases file not found: {cases_path}")
        raw_cases.extend(_load_cases_file(cases_path))
    inline_cases = data.get("cases")
    if inline_cases is not None:
        if not isinstance(inline_cases, list):
            raise ValueError("cases must be a list")
        raw_cases.extend(inline_cases)

    suite_system_prompt = data.get("system_prompt")
    cases: list[Case] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_cases):
        case = Case.from_dict(item, index=idx)
        if case.id in seen_ids:
            raise ValueError(f"Duplicate case id in suite configuration: {case.id}")
        seen_ids.add(case.id)
        if case.system_prompt is None and suite_system_prompt is not None:
            case.system_prompt = str(suite_system_prompt)
        if default_checks:
            existing_types = {c.type for c in case.checks}
            inherited = [c for c in default_checks if c.type not in existing_types]
            case.checks = inherited + case.checks
        cases.append(case)

    return SuiteConfig(
        name=str(data.get("name") or cfg_path.stem),
        provider=provider_name,
        model=model,
        base_url=base_url,
        api_key_env=api_key_env,
        responses_file=responses_file,
        system_prompt=suite_system_prompt,
        default_checks=default_checks,
        gate=gate,
        cases=cases,
    )

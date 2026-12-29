"""YAML/JSONL suite configuration loader."""

from __future__ import annotations

import json
import math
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
                try:
                    parsed = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(
                        f"Invalid JSON on line {lineno} of {path}: {exc}"
                    ) from exc
                if not isinstance(parsed, dict):
                    raise ValueError(f"Case on line {lineno} of {path} must be a JSON object")
                items.append(parsed)
        return items
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML in cases file {path}: {exc}") from exc
    if data is None:
        return []
    if isinstance(data, list):
        if any(not isinstance(item, dict) for item in data):
            raise ValueError(f"All case entries in {path} must be mappings")
        return data
    if isinstance(data, dict) and isinstance(data.get("cases"), list):
        cases_list = data["cases"]
        if any(not isinstance(item, dict) for item in cases_list):
            raise ValueError(f"All case entries in {path} must be mappings")
        return cases_list
    raise ValueError(f"Unsupported cases file format: {path}")


def _resolve_relative(base_dir: Path, raw_path: str | None) -> str | None:
    if raw_path is None:
        return None
    if not isinstance(raw_path, str):
        raise ValueError("Path field in suite configuration must be a string")
    stripped = raw_path.strip()
    if not stripped:
        return None
    p = Path(stripped)
    return str(p if p.is_absolute() else (base_dir / p).resolve())


def _parse_gate_float(
    value: Any,
    *,
    field_name: str,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"gate.{field_name} must be a finite number, got {value!r}")
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError(f"gate.{field_name} must be a finite number, got {value!r}")
    if minimum is not None and maximum is not None and not (minimum <= parsed <= maximum):
        raise ValueError(f"gate.{field_name} must be between {minimum} and {maximum}, got {parsed}")
    if minimum is not None and parsed < minimum:
        raise ValueError(f"gate.{field_name} must be non-negative, got {parsed}")
    return parsed


def load_suite_config(path: str | Path) -> SuiteConfig:
    """Load a SuiteConfig from a YAML or JSON suite file."""
    cfg_path = Path(path).resolve()
    if not cfg_path.is_file():
        raise FileNotFoundError(f"Suite config file not found: {cfg_path}")
    raw_text = cfg_path.read_text(encoding="utf-8")
    try:
        data = (
            json.loads(raw_text)
            if cfg_path.suffix.lower() == ".json"
            else yaml.safe_load(raw_text)
        )
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ValueError(f"Malformed suite configuration at {cfg_path}: {exc}") from exc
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
    min_pass_rate = _parse_gate_float(
        gate_raw.get("min_pass_rate", 1.0),
        field_name="min_pass_rate",
        minimum=0.0,
        maximum=1.0,
    )
    max_total_cost_usd = (
        _parse_gate_float(
            gate_raw["max_total_cost_usd"],
            field_name="max_total_cost_usd",
            minimum=0.0,
        )
        if gate_raw.get("max_total_cost_usd") is not None
        else None
    )
    max_p95_latency_ms = (
        _parse_gate_float(
            gate_raw["max_p95_latency_ms"],
            field_name="max_p95_latency_ms",
            minimum=0.0,
        )
        if gate_raw.get("max_p95_latency_ms") is not None
        else None
    )
    max_avg_latency_ms = (
        _parse_gate_float(
            gate_raw["max_avg_latency_ms"],
            field_name="max_avg_latency_ms",
            minimum=0.0,
        )
        if gate_raw.get("max_avg_latency_ms") is not None
        else None
    )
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

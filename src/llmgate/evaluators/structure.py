"""Deterministic structural, regex, and budget evaluators."""

from __future__ import annotations

import json
import math
import re
from typing import Any

from llmgate.evaluators.base import register_evaluator
from llmgate.models import Case, CheckResult, ProviderResponse

_TYPE_MAP: dict[str, type | tuple[type, ...]] = {
    "str": str,
    "string": str,
    "int": int,
    "integer": int,
    "float": (int, float),
    "number": (int, float),
    "bool": bool,
    "boolean": bool,
    "list": list,
    "array": list,
    "dict": dict,
    "object": dict,
}

_FENCED_JSON_RE = re.compile(r"```(json)?\s*([\s\S]*?)```", re.I)


def _extract_json_text(text: str, extract_fenced: bool) -> str:
    stripped = text.strip()
    if extract_fenced and not stripped.startswith(("{", "[")):
        matches = list(_FENCED_JSON_RE.finditer(stripped))
        if matches:
            ordered = sorted(matches, key=lambda m: 0 if m.group(1) else 1)
            for match in ordered:
                candidate = match.group(2).strip()
                try:
                    json.loads(candidate)
                    return candidate
                except json.JSONDecodeError:
                    continue
            return ordered[0].group(2).strip()
    return stripped


def _validate_schema_types(schema: dict[str, Any]) -> None:
    for expected in schema.values():
        expected_lower = str(expected).lower()
        if expected_lower != "null" and expected_lower not in _TYPE_MAP:
            raise ValueError(f"Unsupported json_valid schema type: {expected!r}")


def _matches_type(value: Any, expected: str) -> bool:
    expected_lower = expected.lower()
    if expected_lower == "null":
        return value is None
    if expected_lower in {"int", "integer", "float", "number"} and isinstance(value, bool):
        return False
    target = _TYPE_MAP.get(expected_lower)
    if target is None:
        raise ValueError(f"Unsupported json_valid schema type: {expected!r}")
    return isinstance(value, target)


def _extract_substring_values(params: dict[str, Any], check_name: str) -> list[str]:
    has_values = "values" in params and params["values"] is not None
    if has_values:
        raw_values = params["values"]
        if not isinstance(raw_values, (list, tuple)):
            raise ValueError(f"{check_name} 'values' must be a list")
        values = [str(v) for v in raw_values if v is not None]
    else:
        values = []
    if not values and "value" in params and params["value"] is not None:
        values = [str(params["value"])]
    if not values:
        raise ValueError(f"{check_name} requires 'value' or non-empty 'values'")
    return values


@register_evaluator("contains")
def check_contains(
    case: Case, response: ProviderResponse, params: dict[str, Any]
) -> CheckResult:
    values = _extract_substring_values(params, "contains")
    case_sensitive = bool(params.get("case_sensitive", False))
    mode = str(params.get("mode", "all")).lower()
    if mode not in {"all", "any"}:
        raise ValueError(f"contains mode must be 'all' or 'any', got {mode!r}")

    haystack = response.output if case_sensitive else response.output.lower()
    needles = values if case_sensitive else [v.lower() for v in values]
    hits = [orig for orig, n in zip(values, needles, strict=True) if n in haystack]

    passed = len(hits) == len(values) if mode == "all" else len(hits) > 0
    score = len(hits) / len(values) if values else 1.0
    missing = [v for v in values if v not in hits]
    reason = (
        f"Matched {len(hits)}/{len(values)} expected substring(s)."
        if passed
        else f"Missing expected substring(s): {', '.join(missing)}"
    )
    return CheckResult(
        check_type="contains",
        passed=passed,
        score=round(score, 4),
        reason=reason,
        details={"matched": hits, "missing": missing},
    )


@register_evaluator("not_contains")
def check_not_contains(
    case: Case, response: ProviderResponse, params: dict[str, Any]
) -> CheckResult:
    values = _extract_substring_values(params, "not_contains")
    case_sensitive = bool(params.get("case_sensitive", False))

    haystack = response.output if case_sensitive else response.output.lower()
    found = [
        orig
        for orig in values
        if (orig if case_sensitive else orig.lower()) in haystack
    ]
    passed = not found
    reason = (
        "No forbidden substrings present."
        if passed
        else f"Found forbidden substring(s): {', '.join(found)}"
    )
    return CheckResult(
        check_type="not_contains",
        passed=passed,
        score=1.0 if passed else 0.0,
        reason=reason,
        details={"found": found},
    )


@register_evaluator("regex")
def check_regex(
    case: Case, response: ProviderResponse, params: dict[str, Any]
) -> CheckResult:
    if "pattern" not in params:
        raise ValueError("regex requires 'pattern' parameter")
    pattern = str(params["pattern"])
    flags_str = str(params.get("flags", "")).lower()
    flags = 0
    if "i" in flags_str:
        flags |= re.IGNORECASE
    if "m" in flags_str:
        flags |= re.MULTILINE
    if "s" in flags_str:
        flags |= re.DOTALL

    try:
        matched = re.search(pattern, response.output, flags=flags) is not None
    except re.error as exc:
        raise ValueError(f"Invalid regex pattern {pattern!r}: {exc}") from exc
    return CheckResult(
        check_type="regex",
        passed=matched,
        score=1.0 if matched else 0.0,
        reason=f"Regex /{pattern}/ {'matched' if matched else 'did not match'}.",
    )


@register_evaluator("exact_match")
def check_exact_match(
    case: Case, response: ProviderResponse, params: dict[str, Any]
) -> CheckResult:
    expected = params.get("expected", case.expected_output)
    if expected is None:
        raise ValueError("exact_match requires 'expected' param or case.expected_output")
    strip = bool(params.get("strip", True))
    case_sensitive = bool(params.get("case_sensitive", True))

    actual_val = response.output.strip() if strip else response.output
    expected_val = str(expected).strip() if strip else str(expected)
    if not case_sensitive:
        actual_val = actual_val.lower()
        expected_val = expected_val.lower()

    passed = actual_val == expected_val
    return CheckResult(
        check_type="exact_match",
        passed=passed,
        score=1.0 if passed else 0.0,
        reason="Output matches expected text." if passed else "Output differs from expected text.",
    )


def _require_limit_int(params: dict[str, Any], check_name: str) -> int:
    if "limit" not in params or params["limit"] is None:
        raise ValueError(f"{check_name} requires a non-negative integer 'limit' parameter")
    raw = params["limit"]
    if isinstance(raw, bool):
        raise ValueError(f"{check_name} 'limit' cannot be a boolean")
    if isinstance(raw, float):
        if not math.isfinite(raw) or not raw.is_integer():
            raise ValueError(
                f"{check_name} 'limit' must be a finite integer, got {raw!r}"
            )
        limit = int(raw)
    elif isinstance(raw, int):
        limit = raw
    elif isinstance(raw, str):
        try:
            limit = int(raw.strip())
        except ValueError as exc:
            raise ValueError(
                f"{check_name} 'limit' must be a non-negative integer, got {raw!r}"
            ) from exc
    else:
        raise ValueError(
            f"{check_name} 'limit' must be a non-negative integer, got {raw!r}"
        )
    if limit < 0:
        raise ValueError(f"{check_name} 'limit' must be >= 0, got {limit}")
    return limit


def _require_limit_float(params: dict[str, Any], check_name: str) -> float:
    if "limit" not in params or params["limit"] is None:
        raise ValueError(f"{check_name} requires a non-negative numeric 'limit' parameter")
    raw = params["limit"]
    if isinstance(raw, bool):
        raise ValueError(f"{check_name} 'limit' cannot be a boolean")
    try:
        limit = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"{check_name} 'limit' must be finite and >= 0, got {raw!r}"
        ) from exc
    if not math.isfinite(limit) or limit < 0.0:
        raise ValueError(f"{check_name} 'limit' must be finite and >= 0, got {limit!r}")
    return limit


@register_evaluator("json_valid")
def check_json_valid(
    case: Case, response: ProviderResponse, params: dict[str, Any]
) -> CheckResult:
    raw_required = params.get("required_keys")
    if raw_required is None:
        required_keys = []
    elif isinstance(raw_required, list):
        required_keys = [str(k) for k in raw_required]
    else:
        raise ValueError("json_valid 'required_keys' must be a list")

    raw_schema = params.get("schema")
    if raw_schema is None:
        schema = {}
    elif isinstance(raw_schema, dict):
        schema = dict(raw_schema)
        _validate_schema_types(schema)
    else:
        raise ValueError("json_valid 'schema' must be a dict")

    extract_fenced = bool(params.get("extract_fenced", True))

    raw_json = _extract_json_text(response.output, extract_fenced=extract_fenced)
    try:
        parsed = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        return CheckResult(
            check_type="json_valid",
            passed=False,
            score=0.0,
            reason=f"Invalid JSON: {exc.msg} (line {exc.lineno}, col {exc.colno})",
        )

    errors: list[str] = []
    if (required_keys or schema) and not isinstance(parsed, dict):
        errors.append(f"Expected JSON object, got {type(parsed).__name__}")
    elif isinstance(parsed, dict):
        for key in required_keys:
            if key not in parsed:
                errors.append(f"Missing required key '{key}'")
        for key, expected_type in schema.items():
            if key not in parsed:
                errors.append(f"Missing schema key '{key}'")
            elif not _matches_type(parsed[key], str(expected_type)):
                errors.append(
                    f"Key '{key}' expected {expected_type}, got {type(parsed[key]).__name__}"
                )

    passed = not errors
    reason = "Valid JSON satisfying all schema constraints." if passed else "; ".join(errors)
    return CheckResult(
        check_type="json_valid",
        passed=passed,
        score=1.0 if passed else 0.0,
        reason=reason,
        details={"errors": errors},
    )


@register_evaluator("max_words")
def check_max_words(
    case: Case, response: ProviderResponse, params: dict[str, Any]
) -> CheckResult:
    limit = _require_limit_int(params, "max_words")
    count = len(response.output.split())
    passed = count <= limit
    return CheckResult(
        check_type="max_words",
        passed=passed,
        score=1.0 if passed else 0.0,
        reason=f"Word count {count} <= {limit}." if passed else f"Word count {count} > {limit}.",
        details={"word_count": count, "limit": limit},
    )


@register_evaluator("min_words")
def check_min_words(
    case: Case, response: ProviderResponse, params: dict[str, Any]
) -> CheckResult:
    limit = _require_limit_int(params, "min_words")
    count = len(response.output.split())
    passed = count >= limit
    return CheckResult(
        check_type="min_words",
        passed=passed,
        score=1.0 if passed else 0.0,
        reason=f"Word count {count} >= {limit}." if passed else f"Word count {count} < {limit}.",
        details={"word_count": count, "limit": limit},
    )


@register_evaluator("max_latency_ms")
def check_max_latency(
    case: Case, response: ProviderResponse, params: dict[str, Any]
) -> CheckResult:
    limit = _require_limit_float(params, "max_latency_ms")
    passed = response.latency_ms <= limit
    return CheckResult(
        check_type="max_latency_ms",
        passed=passed,
        score=1.0 if passed else 0.0,
        reason=(
            f"Latency {response.latency_ms:.1f} ms <= {limit:.1f} ms."
            if passed
            else f"Latency {response.latency_ms:.1f} ms > {limit:.1f} ms."
        ),
    )


@register_evaluator("max_cost_usd")
def check_max_cost(
    case: Case, response: ProviderResponse, params: dict[str, Any]
) -> CheckResult:
    limit = _require_limit_float(params, "max_cost_usd")
    passed = response.cost_usd <= limit
    return CheckResult(
        check_type="max_cost_usd",
        passed=passed,
        score=1.0 if passed else 0.0,
        reason=(
            f"Cost ${response.cost_usd:.6f} <= ${limit:.6f}."
            if passed
            else f"Cost ${response.cost_usd:.6f} > ${limit:.6f}."
        ),
    )


@register_evaluator("max_tokens")
def check_max_tokens(
    case: Case, response: ProviderResponse, params: dict[str, Any]
) -> CheckResult:
    limit = _require_limit_int(params, "max_tokens")
    total = response.total_tokens
    passed = total <= limit
    return CheckResult(
        check_type="max_tokens",
        passed=passed,
        score=1.0 if passed else 0.0,
        reason=f"Tokens {total} <= {limit}." if passed else f"Tokens {total} > {limit}.",
    )

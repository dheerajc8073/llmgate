"""Deterministic offline replay provider for CI and snapshot testing."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from llmgate.models import Case, ProviderResponse


def _load_responses_file(path: Path) -> dict[str, dict[str, Any]]:
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".jsonl":
        mapping: dict[str, dict[str, Any]] = {}
        for lineno, line in enumerate(raw.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            if not isinstance(item, dict) or "id" not in item or not str(item["id"]).strip():
                raise ValueError(
                    f"Replay JSONL line {lineno} in {path} must be an object with 'id'"
                )
            cid = str(item["id"])
            mapping[cid] = item
        return mapping
    data = json.loads(raw)
    if isinstance(data, list):
        mapping = {}
        for idx, item in enumerate(data):
            if not isinstance(item, dict) or "id" not in item or not str(item["id"]).strip():
                raise ValueError(f"Replay JSON item {idx} in {path} must be an object with 'id'")
            mapping[str(item["id"])] = item
        return mapping
    if isinstance(data, dict):
        return {
            str(k): (v if isinstance(v, dict) else {"output": str(v)})
            for k, v in data.items()
        }
    raise ValueError(f"Unsupported replay file structure in {path}")


def _parse_non_negative_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"Replay {field_name} must be a non-negative finite number, got {value!r}")
    parsed = float(value)
    if not math.isfinite(parsed) or parsed < 0.0:
        raise ValueError(f"Replay {field_name} must be a non-negative finite number, got {value!r}")
    return parsed


def _parse_non_negative_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"Replay {field_name} must be a non-negative integer, got {value!r}")
    return value


class ReplayProvider:
    """Returns pre-recorded outputs from a JSON/JSONL fixture or case.metadata."""

    name = "replay"

    def __init__(
        self,
        *,
        model: str = "replay-fixture",
        responses: dict[str, Any] | None = None,
        responses_file: str | Path | None = None,
    ) -> None:
        self.model = model
        self._responses: dict[str, dict[str, Any]] = {}
        if responses_file is not None:
            self._responses.update(_load_responses_file(Path(responses_file)))
        if responses is not None:
            for k, v in responses.items():
                self._responses[str(k)] = v if isinstance(v, dict) else {"output": str(v)}

    def generate(self, case: Case) -> ProviderResponse:
        record = self._responses.get(case.id)
        if record is None and "mock_output" in case.metadata:
            record = {
                "output": case.metadata["mock_output"],
                "latency_ms": case.metadata.get("mock_latency_ms", 5.0),
                "input_tokens": case.metadata.get("mock_input_tokens", 0),
                "output_tokens": case.metadata.get("mock_output_tokens", 0),
                "cost_usd": case.metadata.get("mock_cost_usd", 0.0),
            }
        if record is None:
            raise KeyError(
                f"No replay response found for case '{case.id}'. "
                "Provide it in responses_file or case.metadata['mock_output']."
            )
        return ProviderResponse(
            output=str(record.get("output", "")),
            model=str(record.get("model", self.model)),
            latency_ms=_parse_non_negative_float(record.get("latency_ms", 0.0), "latency_ms"),
            input_tokens=_parse_non_negative_int(record.get("input_tokens", 0), "input_tokens"),
            output_tokens=_parse_non_negative_int(record.get("output_tokens", 0), "output_tokens"),
            cost_usd=_parse_non_negative_float(record.get("cost_usd", 0.0), "cost_usd"),
            raw=dict(record),
        )

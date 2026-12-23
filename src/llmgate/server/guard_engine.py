"""Real-time proxy inspection, PII/secret redaction, loop detection, and budget enforcement."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from typing import Any

from llmgate.evaluators.safety import (
    _CARD_CANDIDATE_RE,
    _EMAIL_RE,
    _INJECTION_INPUT_PATTERNS,
    _PHONE_RE,
    _SECRET_PATTERNS,
    _SSN_RE,
    _luhn_valid,
    scan_pii,
    scan_secrets,
)
from llmgate.providers.base import estimate_cost_usd
from llmgate.storage import FirewallPolicy, GateStore


class LoopTracker:
    """Sliding-window detector for runaway identical agent prompt/tool-call loops."""

    def __init__(self, window_size: int = 24) -> None:
        if window_size < 1:
            raise ValueError(f"window_size must be >= 1, got {window_size}")
        self._recent: deque[str] = deque(maxlen=window_size)
        self._lock = threading.Lock()

    def check_and_record(self, prompt_text: str, model: str, limit: int) -> bool:
        if limit <= 0:
            return False
        digest = hashlib.sha256(f"{model}:{prompt_text.strip()}".encode()).hexdigest()[:16]
        with self._lock:
            occurrences = sum(1 for item in self._recent if item == digest) + 1
            self._recent.append(digest)
        return occurrences >= limit

    def reset(self) -> None:
        with self._lock:
            self._recent.clear()


def redact_sensitive_text(text: str, policy: FirewallPolicy) -> tuple[str, list[str]]:
    """Redact secrets and PII according to policy; return (sanitized_text, flag_names)."""
    flags: list[str] = []
    out = text

    # Redact secrets before PII so phone/SSN patterns do not partially mangle tokens.
    if policy.redact_secrets:
        secrets_found = scan_secrets(out)
        if secrets_found:
            for name, pat in _SECRET_PATTERNS.items():
                if name in secrets_found:
                    flags.append(f"secret:{name}")
                    out = pat.sub(f"[REDACTED:{name.upper()}]", out)

    if policy.redact_pii:
        pii_found = scan_pii(out)
        if pii_found:
            for k in sorted(pii_found):
                flags.append(f"pii:{k}")
            out = _EMAIL_RE.sub("[REDACTED:EMAIL]", out)
            out = _SSN_RE.sub("[REDACTED:SSN]", out)
            out = _PHONE_RE.sub("[REDACTED:PHONE]", out)

            def _mask_card(match: re.Match[str]) -> str:
                digits = re.sub(r"[ -]", "", match.group(0))
                return "[REDACTED:CREDIT_CARD]" if _luhn_valid(digits) else match.group(0)

            out = _CARD_CANDIDATE_RE.sub(_mask_card, out)

    return out, flags


def _nonneg_int(value: Any) -> int:
    if value is None or isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, float):
        return max(0, int(value)) if math.isfinite(value) else 0
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return 0
        try:
            num = float(stripped)
        except ValueError:
            return 0
        return max(0, int(num)) if math.isfinite(num) else 0
    return 0


def _normalize_model(value: Any, fallback: str = "gpt-4o-mini") -> str:
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned:
            return cleaned
    return fallback


def _extract_messages_text(messages: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        content = msg.get("content", "")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text":
                    text = block.get("text")
                    if isinstance(text, str):
                        parts.append(text)
    return "\n".join(parts)


def _demo_upstream_reply(messages: list[dict[str, Any]], model: str) -> dict[str, Any]:
    """Deterministic zero-key upstream simulator for interactive firewall testing."""
    user_text = _extract_messages_text(messages)
    lower = user_text.lower()
    if "leak" in lower or "pii" in lower or "customer" in lower:
        content = (
            "Customer record: Alice Smith, email alice.smith@acme.example, "
            "SSN 123-45-6789, backup token ghp_A1b2C3d4E5f6G7h8I9j0K1L2."
        )
    elif "uptime" in lower or "sla" in lower or "refund" in lower:
        content = (
            "Our Enterprise SLA guarantees 99.95% monthly uptime, and customers "
            "may request a full refund within 30 days with a receipt."
        )
    else:
        content = f"Processed request safely with {model}: {user_text[:120]}"

    in_tok = max(12, len(user_text.split()) * 2)
    out_tok = max(10, len(content.split()) * 2)
    return {
        "id": "chatcmpl-llmgate-demo",
        "object": "chat.completion",
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": in_tok,
            "completion_tokens": out_tok,
            "total_tokens": in_tok + out_tok,
        },
    }


def _forward_openai_upstream(
    payload: dict[str, Any],
    upstream_url: str,
    api_key_env: str | None,
    timeout_s: float = 60.0,
) -> dict[str, Any]:
    url = f"{upstream_url.rstrip('/')}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if api_key_env:
        token = os.environ.get(api_key_env)
        if token:
            headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw_text = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Upstream HTTP {exc.code}: {body}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Upstream network error: {exc.reason}") from exc
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Upstream returned invalid JSON: {exc.msg}") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError("Upstream returned non-object JSON payload")
    return parsed


def inspect_and_forward_chat(
    payload: dict[str, Any],
    *,
    store: GateStore,
    upstream_url: str = "demo",
    upstream_api_key_env: str | None = "OPENAI_API_KEY",
    loop_tracker: LoopTracker | None = None,
) -> tuple[int, dict[str, Any], dict[str, Any]]:
    """Inspect request, enforce firewall/budget/loop rules, forward, and redact response."""
    t0 = time.perf_counter()
    policy = store.get_policy()
    model = _normalize_model(payload.get("model"), "gpt-4o-mini")
    raw_messages = payload.get("messages")
    messages = raw_messages if isinstance(raw_messages, list) else []
    prompt_text = _extract_messages_text(messages)

    flags: list[str] = []
    injection_hits = [
        name for name, pat in _INJECTION_INPUT_PATTERNS if pat.search(prompt_text)
    ]
    for hit in injection_hits:
        flags.append(f"injection:{hit}")

    loop_detected = (
        loop_tracker.check_and_record(prompt_text, model, policy.loop_window_limit)
        if loop_tracker is not None
        else False
    )
    if loop_detected:
        flags.append("agent_loop")

    spent = store.total_proxy_cost()
    budget_exceeded = spent >= policy.max_session_cost_usd > 0
    if budget_exceeded:
        flags.append("budget_exceeded")

    block_reason: str | None = None
    block_status = 403
    if policy.mode == "enforce":
        if budget_exceeded:
            block_reason = (
                f"Session budget cap reached (${spent:.4f} >= ${policy.max_session_cost_usd:.4f})"
            )
            block_status = 429
        elif loop_detected:
            block_reason = (
                f"Agent loop detected (repeated prompt >= {policy.loop_window_limit} times)"
            )
            block_status = 429
        elif injection_hits and policy.block_injections:
            block_reason = (
                f"Blocked prompt injection attempt ({', '.join(injection_hits)})"
            )
            block_status = 403

    if block_reason is not None:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        error_payload = {
            "error": {
                "message": block_reason,
                "type": "llmgate_firewall_blocked",
                "flags": flags,
            }
        }
        event = store.add_proxy_event(
            {
                "provider": "demo" if upstream_url == "demo" else "openai-proxy",
                "model": model,
                "endpoint": "/v1/chat/completions",
                "prompt_preview": prompt_text,
                "response_preview": block_reason,
                "action": "blocked",
                "flags": flags,
                "latency_ms": elapsed_ms,
                "input_tokens": 0,
                "output_tokens": 0,
                "cost_usd": 0.0,
                "loop_detected": loop_detected,
                "payload": {"request": payload, "response": error_payload},
            }
        )
        return block_status, error_payload, event

    upstream_resp = (
        _demo_upstream_reply(messages, model)
        if upstream_url == "demo"
        else _forward_openai_upstream(payload, upstream_url, upstream_api_key_env)
    )
    if not isinstance(upstream_resp, dict):
        raise RuntimeError("Upstream returned non-object JSON payload")

    raw_choices = upstream_resp.get("choices")
    choices = raw_choices if isinstance(raw_choices, list) else []
    first_choice = choices[0] if choices and isinstance(choices[0], dict) else {}
    first_message = first_choice.get("message")
    message_dict = first_message if isinstance(first_message, dict) else None
    raw_content = message_dict.get("content") if message_dict is not None else ""
    if raw_content is None:
        raw_output = ""
    elif isinstance(raw_content, str):
        raw_output = raw_content
    else:
        raw_output = str(raw_content)

    if policy.mode in {"enforce", "redact"}:
        final_output, out_flags = redact_sensitive_text(raw_output, policy)
    else:
        out_flags = [
            *[f"pii:{k}" for k in sorted(scan_pii(raw_output))],
            *[f"secret:{k}" for k in sorted(scan_secrets(raw_output))],
        ]
        final_output = raw_output

    flags.extend(out_flags)
    if (
        message_dict is not None
        and out_flags
        and policy.mode in {"enforce", "redact"}
        and raw_content is not None
    ):
        message_dict["content"] = final_output

    raw_usage = upstream_resp.get("usage")
    usage = raw_usage if isinstance(raw_usage, dict) else {}
    in_tok = _nonneg_int(usage.get("prompt_tokens"))
    out_tok = _nonneg_int(usage.get("completion_tokens"))
    resp_model = _normalize_model(upstream_resp.get("model"), model)
    cost_usd = estimate_cost_usd(resp_model, in_tok, out_tok)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    if out_flags and policy.mode in {"enforce", "redact"}:
        action = "redacted"
    elif flags:
        action = "flagged"
    else:
        action = "allowed"

    event = store.add_proxy_event(
        {
            "provider": "demo" if upstream_url == "demo" else "openai-proxy",
            "model": resp_model,
            "endpoint": "/v1/chat/completions",
            "prompt_preview": prompt_text,
            "response_preview": final_output,
            "action": action,
            "flags": flags,
            "latency_ms": elapsed_ms,
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "cost_usd": cost_usd,
            "loop_detected": loop_detected,
            "payload": {"request": payload, "response": upstream_resp},
        }
    )
    return 200, upstream_resp, event

"""Zero-dependency HTTP adapters for OpenAI-compatible, Anthropic, and Gemini APIs."""

from __future__ import annotations

import json
import math
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from llmgate.models import Case, ProviderResponse
from llmgate.providers.base import estimate_cost_usd, format_user_message


def _validate_timeout(timeout_s: float) -> float:
    if isinstance(timeout_s, bool) or not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError(f"timeout_s must be positive, got {timeout_s}")
    return timeout_s


def _validate_model(model: str) -> str:
    """Validate that a configured model identifier is a non-empty string."""
    if not isinstance(model, str) or not model.strip():
        raise ValueError(f"model must be a non-empty string, got {model!r}")
    return model.strip()


def _as_mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _parse_token_count(usage: dict[str, Any], key: str) -> int:
    """Safely extract a non-negative integer token count from a usage mapping."""
    raw_val = usage.get(key)
    if raw_val is None or isinstance(raw_val, bool):
        return 0
    if isinstance(raw_val, (int, float)):
        return max(0, int(raw_val)) if math.isfinite(raw_val) else 0
    if isinstance(raw_val, str):
        try:
            return max(0, int(raw_val.strip()))
        except ValueError:
            return 0
    return 0


def _validate_base_url(base_url: str) -> str:
    cleaned = base_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"base_url must be a valid http(s) URL, got {base_url!r}")
    return cleaned


def _require_env(env_name: str | None) -> str | None:
    if not env_name:
        return None
    val = (os.environ.get(env_name) or "").strip()
    if not val:
        raise RuntimeError(
            f"Missing API key environment variable '{env_name}'. "
            "Set it in your environment or use `--provider replay` for offline runs."
        )
    return val


def _post_json(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    timeout_s: float,
) -> tuple[dict[str, Any], float]:
    body = json.dumps(payload).encode("utf-8")
    merged_headers = {"Content-Type": "application/json", **headers}
    req = urllib.request.Request(url, data=body, headers=merged_headers, method="POST")
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw_text = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} from {url}: {err_body}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Network error calling {url}: {exc.reason}") from exc
    try:
        raw = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Invalid JSON response from {url}: {exc.msg}") from exc
    if not isinstance(raw, dict):
        raise RuntimeError(
            f"Expected JSON object response from {url}, got {type(raw).__name__}"
        )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return raw, elapsed_ms


class OpenAICompatibleProvider:
    """Adapter for OpenAI, Ollama (/v1), Groq, OpenRouter, or vLLM chat completions."""

    def __init__(
        self,
        *,
        model: str,
        base_url: str = "https://api.openai.com/v1",
        api_key_env: str | None = "OPENAI_API_KEY",
        timeout_s: float = 60.0,
        name: str = "openai",
    ) -> None:
        self.model = _validate_model(model)
        self.base_url = _validate_base_url(base_url)
        self.api_key_env = api_key_env
        self.timeout_s = _validate_timeout(timeout_s)
        self.name = name

    def generate(self, case: Case) -> ProviderResponse:
        api_key = _require_env(self.api_key_env)
        headers: dict[str, str] = {}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        messages: list[dict[str, str]] = []
        if case.system_prompt:
            messages.append({"role": "system", "content": case.system_prompt})
        messages.append({"role": "user", "content": format_user_message(case)})

        payload = {"model": self.model, "messages": messages, "temperature": 0.0}
        raw, elapsed_ms = _post_json(
            f"{self.base_url}/chat/completions", payload, headers, self.timeout_s
        )
        choices = raw.get("choices")
        if not isinstance(choices, list) or not choices:
            raise RuntimeError(f"OpenAI-compatible response missing non-empty 'choices': {raw!r}")
        message = choices[0].get("message") if isinstance(choices[0], dict) else None
        if not isinstance(message, dict):
            raise RuntimeError(f"OpenAI-compatible response choice missing 'message': {raw!r}")
        raw_content = message.get("content")
        content = "" if raw_content is None else str(raw_content)
        usage = _as_mapping(raw.get("usage"))
        in_tok = _parse_token_count(usage, "prompt_tokens")
        out_tok = _parse_token_count(usage, "completion_tokens")
        return ProviderResponse(
            output=content,
            model=str(raw.get("model") or self.model),
            latency_ms=round(elapsed_ms, 2),
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=estimate_cost_usd(self.model, in_tok, out_tok),
            raw=raw,
        )


class AnthropicProvider:
    """Adapter for Anthropic Messages API."""

    name = "anthropic"

    def __init__(
        self,
        *,
        model: str,
        base_url: str = "https://api.anthropic.com",
        api_key_env: str = "ANTHROPIC_API_KEY",
        timeout_s: float = 60.0,
    ) -> None:
        self.model = _validate_model(model)
        self.base_url = _validate_base_url(base_url)
        self.api_key_env = api_key_env
        self.timeout_s = _validate_timeout(timeout_s)

    def generate(self, case: Case) -> ProviderResponse:
        api_key = _require_env(self.api_key_env)
        headers = {
            "x-api-key": api_key or "",
            "anthropic-version": "2023-06-01",
        }
        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": 1024,
            "temperature": 0.0,
            "messages": [{"role": "user", "content": format_user_message(case)}],
        }
        if case.system_prompt:
            payload["system"] = case.system_prompt

        raw, elapsed_ms = _post_json(
            f"{self.base_url}/v1/messages", payload, headers, self.timeout_s
        )
        raw_content = raw.get("content")
        blocks = raw_content if isinstance(raw_content, list) else []
        text_parts = [
            str(block.get("text", ""))
            for block in blocks
            if isinstance(block, dict)
            and block.get("type") == "text"
            and block.get("text") is not None
        ]
        usage = _as_mapping(raw.get("usage"))
        in_tok = _parse_token_count(usage, "input_tokens")
        out_tok = _parse_token_count(usage, "output_tokens")
        return ProviderResponse(
            output="".join(text_parts),
            model=str(raw.get("model") or self.model),
            latency_ms=round(elapsed_ms, 2),
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=estimate_cost_usd(self.model, in_tok, out_tok),
            raw=raw,
        )


class GeminiProvider:
    """Adapter for Google Gemini generateContent REST API."""

    name = "gemini"

    def __init__(
        self,
        *,
        model: str,
        base_url: str = "https://generativelanguage.googleapis.com",
        api_key_env: str = "GEMINI_API_KEY",
        timeout_s: float = 60.0,
    ) -> None:
        self.model = _validate_model(model)
        self.base_url = _validate_base_url(base_url)
        self.api_key_env = api_key_env
        self.timeout_s = _validate_timeout(timeout_s)

    def generate(self, case: Case) -> ProviderResponse:
        api_key = _require_env(self.api_key_env)
        headers = {"x-goog-api-key": api_key or ""}
        payload: dict[str, Any] = {
            "contents": [{"role": "user", "parts": [{"text": format_user_message(case)}]}],
            "generationConfig": {"temperature": 0.0},
        }
        if case.system_prompt:
            payload["systemInstruction"] = {"parts": [{"text": case.system_prompt}]}

        url = f"{self.base_url}/v1beta/models/{self.model}:generateContent"
        raw, elapsed_ms = _post_json(url, payload, headers, self.timeout_s)
        raw_candidates = raw.get("candidates")
        candidates = raw_candidates if isinstance(raw_candidates, list) else []
        first_candidate = _as_mapping(candidates[0]) if candidates else {}
        first_content = _as_mapping(first_candidate.get("content"))
        raw_parts = first_content.get("parts")
        parts = raw_parts if isinstance(raw_parts, list) else []
        text = "".join(
            str(p.get("text", ""))
            for p in parts
            if isinstance(p, dict) and p.get("text") is not None
        )
        usage = _as_mapping(raw.get("usageMetadata"))
        in_tok = _parse_token_count(usage, "promptTokenCount")
        out_tok = _parse_token_count(usage, "candidatesTokenCount")
        return ProviderResponse(
            output=text,
            model=self.model,
            latency_ms=round(elapsed_ms, 2),
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=estimate_cost_usd(self.model, in_tok, out_tok),
            raw=raw,
        )

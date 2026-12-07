"""Provider protocol, pricing estimates, and factory."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Protocol

from llmgate.models import Case, ProviderResponse

# Approximate USD per 1M tokens (input, output) for cost estimation when API omits cost.
_MODEL_PRICING_PER_M: dict[str, tuple[float, float]] = {
    "gpt-4o": (2.50, 10.00),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4.1": (2.00, 8.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "claude-sonnet-4": (3.00, 15.00),
    "claude-haiku-4": (0.80, 4.00),
    "gemini-2.5-flash": (0.15, 0.60),
    "gemini-2.5-pro": (1.25, 10.00),
}


def estimate_cost_usd(model: str, input_tokens: int, output_tokens: int) -> float:
    """Estimate USD cost from model prefix table; returns 0.0 if unknown/local."""
    model_lower = model.lower()
    for prefix, (in_rate, out_rate) in _MODEL_PRICING_PER_M.items():
        if model_lower.startswith(prefix):
            return round(
                (input_tokens * in_rate + output_tokens * out_rate) / 1_000_000.0,
                8,
            )
    return 0.0


class Provider(Protocol):
    """Protocol implemented by all model/replay providers."""

    name: str
    model: str

    def generate(self, case: Case) -> ProviderResponse:
        """Produce a response for the given evaluation case."""
        ...


def format_user_message(case: Case) -> str:
    """Combine optional context passages and prompt into a standard user turn."""
    if not case.context:
        return case.prompt
    context_block = "\n\n".join(f"[{i + 1}] {c}" for i, c in enumerate(case.context))
    return f"Context:\n{context_block}\n\nQuestion:\n{case.prompt}"


class CallableProvider:
    """Adapter wrapping any Python callable `(Case) -> str | ProviderResponse`."""

    def __init__(
        self,
        fn: Callable[[Case], str | ProviderResponse],
        *,
        name: str = "callable",
        model: str = "custom",
    ) -> None:
        self._fn = fn
        self.name = name
        self.model = model

    def generate(self, case: Case) -> ProviderResponse:
        result = self._fn(case)
        if isinstance(result, ProviderResponse):
            return result
        return ProviderResponse(output=str(result), model=self.model)


def build_provider(
    provider_name: str,
    *,
    model: str = "replay-default",
    base_url: str | None = None,
    api_key_env: str | None = None,
    responses: dict[str, Any] | None = None,
    responses_file: str | None = None,
    timeout_s: float = 60.0,
) -> Provider:
    """Instantiate a built-in provider by name."""
    from llmgate.providers.http_providers import (
        AnthropicProvider,
        GeminiProvider,
        OpenAICompatibleProvider,
    )
    from llmgate.providers.replay import ReplayProvider

    key = provider_name.strip().lower()
    if key == "replay":
        return ReplayProvider(
            model=model,
            responses=responses,
            responses_file=responses_file,
        )
    if key in {"openai", "openai-compatible", "ollama"}:
        default_url = (
            "http://localhost:11434/v1" if key == "ollama" else "https://api.openai.com/v1"
        )
        default_env = None if key == "ollama" else "OPENAI_API_KEY"
        return OpenAICompatibleProvider(
            model=model,
            base_url=base_url or default_url,
            api_key_env=api_key_env if api_key_env is not None else default_env,
            timeout_s=timeout_s,
            name=key,
        )
    if key == "anthropic":
        return AnthropicProvider(
            model=model,
            base_url=base_url or "https://api.anthropic.com",
            api_key_env=api_key_env or "ANTHROPIC_API_KEY",
            timeout_s=timeout_s,
        )
    if key == "gemini":
        return GeminiProvider(
            model=model,
            base_url=base_url or "https://generativelanguage.googleapis.com",
            api_key_env=api_key_env or "GEMINI_API_KEY",
            timeout_s=timeout_s,
        )
    raise ValueError(
        f"Unsupported provider '{provider_name}'. "
        "Choose from: replay, openai, openai-compatible, ollama, anthropic, gemini."
    )

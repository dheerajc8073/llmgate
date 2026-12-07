# Contributing to `llmgate`

Contributions are welcome — bug fixes, new evaluators, provider adapters, and real-world eval templates.

## Local Setup

```bash
uv venv
uv pip install -e ".[dev]"
pytest
ruff check src tests
```

## Guidelines

1. Keep runtime dependencies minimal (standard library HTTP/JSON over heavy client SDKs unless strictly optional).
2. Every evaluator and provider must have deterministic unit tests that run offline without external API keys.
3. Run `ruff check src tests` and `pytest` before opening a pull request.

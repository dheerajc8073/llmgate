# Contributing to `llmgate`

Contributions are welcome — bug fixes, new evaluators, provider adapters, and real-world eval templates.

## Local Setup

```bash
uv run --extra dev pytest
uv run --extra dev ruff check src tests
```

Or with a virtual environment:

```bash
uv venv
uv pip install -e ".[dev]"
pytest
ruff check src tests
```

### Web Dashboard (optional)

```bash
cd web
npm ci
npm run build
```

## Guidelines

1. Keep runtime dependencies minimal (standard library HTTP/JSON over heavy client SDKs unless strictly optional).
2. Every evaluator and provider must have deterministic unit tests that run offline without external API keys.
3. Run `ruff check src tests` and `pytest` before opening a pull request.

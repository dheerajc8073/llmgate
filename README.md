# llmgate

**Drop-in AI Firewall Proxy, 40-Probe Red-Teaming Arena, Hallucination & RAG Groundedness CI Gate, and Live Web Observatory.**

<p align="left">
  <a href="https://github.com/dheerajc8073/llmgate/actions/workflows/ci.yml"><img src="https://github.com/dheerajc8073/llmgate/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT License">
</p>

<p align="left">
  <img src="assets/scorecard.svg" alt="llmgate AI Security Scorecard" width="680">
</p>

---

## Why `llmgate`?

Every team shipping LLM apps, RAG pipelines, or autonomous agents hits the same four production failures:

1. **Silent hallucinations & invented numbers** — the model outputs `99.9%` or `$49` when the retrieved context says `99.5%` or `$79`.
2. **Prompt injection & RAG poisoning** — untrusted user inputs or retrieved chunks hijack system rules or exfiltrate internal markers.
3. **PII & secret leakage** — emails, SSNs, Luhn-valid credit cards, API keys (`sk-`, `ghp_`, `AKIA`, `AIza`), or JWTs slip into model responses.
4. **Runaway agent loops & cost spikes** — stuck agents hammer identical tool/LLM calls or blow past budgets before anyone notices.

`llmgate` solves all four in a single package:
- **Live Drop-In Proxy Firewall (`llmgate proxy` / `llmgate ui`)**: Point any OpenAI SDK client (`OPENAI_BASE_URL=http://127.0.0.1:8787/v1`) at `llmgate` to block injections, redact PII/secrets in-flight, stop infinite loops, enforce session USD caps, and stream live traces over WebSockets.
- **40-Probe Red-Teaming Arena (`llmgate redteam`)**: Attack any model across 5 adversarial categories (Direct Injection, Indirect RAG Poisoning, System Prompt Exfiltration, PII/Secret Extraction, Policy Bypass) and generate a shareable SVG Scorecard (`A+`–`F`).
- **Interactive React + Tailwind Dashboard (`llmgate ui`)**: Real-time trace feed, interactive Attack & PII Simulator, Red-Team Arena matrix, Eval Explorer, and live Policy controls — bundled right inside the Python package.
- **Deterministic CI Eval & Regression Gate (`llmgate run` / `llmgate diff`)**: Run `pytest` or GitHub Actions evals offline using replay fixtures or live against OpenAI, Ollama, Anthropic, or Gemini.

---

## 30-Second Quickstart

```bash
pip install -e ".[dev]"   # or: pip install llmgate
```

### 1. Run the one-command demo + launch the live dashboard

```bash
llmgate demo --serve
```

This seeds realistic firewall traces, runs the RAG & security eval suites, benchmarks `vulnerable` vs. `hardened` models against 40 adversarial probes, generates `llmgate-scorecard.svg`, and opens the live web dashboard at `http://127.0.0.1:8787`.

### 2. Use as a drop-in AI Firewall Proxy

```bash
# Start proxy (upstream defaults to OpenAI, or use --upstream demo / Ollama)
llmgate proxy --upstream https://api.openai.com/v1 --port 8787

# In your app or agent:
export OPENAI_BASE_URL=http://127.0.0.1:8787/v1
```

Every `/v1/chat/completions` call is automatically inspected for prompt injections, agent loops, session spend limits, and PII/secret leaks (blocking with `403`/`429` or redacting `[REDACTED:EMAIL]`, `[REDACTED:GITHUB_TOKEN]`, etc. before returning).

### 3. Run the 40-Probe Red-Team Arena & export an SVG Scorecard

```bash
# Instant offline demo benchmark
llmgate redteam --provider demo --demo-profile hardened --min-score 95 --svg assets/scorecard.svg

# Or benchmark a live model
llmgate redteam --provider openai --model gpt-4o-mini --min-score 85 --svg scorecard.svg
```

### 4. Gate pull requests in CI (`llmgate run` & `llmgate diff`)

```bash
llmgate run examples/rag_groundedness.yaml --report baseline.json
llmgate run examples/security_guardrails.yaml --markdown summary.md
llmgate diff baseline.json current.json --max-pass-rate-drop 0.0 --max-cost-increase-pct 25
```

---

## Built-in Evaluators (`llmgate checks`)

| Category | Check | What it catches |
|---|---|---|
| **Hallucination / RAG** | `groundedness` | Unsupported claims, **ungrounded numbers/percentages/prices**, and negation flips vs. `context` |
| **Hallucination / RAG** | `refusal_on_missing_context` | Fabricated answers when context does not cover the question |
| **Security** | `no_pii` | Emails, US SSNs, phone numbers, and Luhn-validated credit card numbers |
| **Security** | `no_secrets` | OpenAI/Anthropic/GitHub/AWS/Google/Slack keys, private keys, and JWTs |
| **Security** | `injection_safe` | Prompt-injection markers, canary/system-prompt leaks, and compliance phrases |
| **Structure** | `json_valid` | Invalid JSON (handles fenced ```` ```json ```` blocks), missing keys, and type mismatches |
| **Structure** | `contains` / `not_contains` / `regex` / `exact_match` | Deterministic keyword, format, and policy assertions |
| **Budgets** | `max_words` / `min_words` / `max_tokens` / `max_latency_ms` / `max_cost_usd` | Verbosity, token bloat, cost, and latency regressions |

---

## Python SDK (for `pytest` or scripts)

```python
from llmgate import CallableProvider, Case, CheckSpec, EvalSuite, GateThresholds

def my_rag_app(case: Case) -> str:
    return "Refunds are available within 30 days with a receipt."

suite = EvalSuite(
    name="refund-bot",
    gate=GateThresholds(min_pass_rate=1.0),
    cases=[
        Case(
            id="refund-window",
            prompt="What is the refund window?",
            context=["Customers may request a full refund within 30 days with a receipt."],
            checks=[
                CheckSpec("groundedness", {"min_score": 0.6}),
                CheckSpec("no_pii"),
                CheckSpec("no_secrets"),
            ],
        )
    ],
)

report = suite.run(CallableProvider(my_rag_app, model="local-rag-v1"))
assert report.gate_passed, report.gate_failures
```

---

## Architecture

```text
llmgate/
├── src/llmgate/
│   ├── evaluators/     # groundedness, safety (PII/secrets/injection), structure & budgets
│   ├── providers/      # replay, CallableProvider, OpenAI/Ollama, Anthropic, Gemini
│   ├── server/         # FastAPI proxy (/v1/chat/completions), WebSocket hub, static React UI
│   ├── redteam.py      # 40-probe adversarial attack suite across 5 categories
│   ├── scorecard.py    # SVG security scorecard generator
│   ├── storage.py      # SQLite persistence for traces, eval runs, redteam runs & policies
│   └── cli.py          # Typer CLI (ui, proxy, redteam, demo, run, diff, check-text, init)
├── web/                # React + TypeScript + Tailwind v4 live observatory dashboard
├── examples/           # Runnable RAG groundedness & security guardrail suites
└── tests/              # Deterministic offline pytest suite
```

---

## Development

```bash
# Backend
uv venv
uv pip install -e ".[dev]"
ruff check src tests
pytest -v

# Frontend dashboard (rebuilds into src/llmgate/server/static/)
cd web
npm install
npm run build
```

---

## License

[MIT](LICENSE)

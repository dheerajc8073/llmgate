# llmgate

**Zero-fluff LLM evaluation, hallucination/groundedness checking, prompt-injection & PII guardrails, and CI regression gating.**

`llmgate` gives AI engineers a fast, deterministic quality & safety gate that runs in `pytest` and GitHub Actions—without requiring heavyweight frameworks or burning API tokens on every PR.

## Why `llmgate`?

Teams shipping LLM apps and RAG pipelines keep running into the same four production failures:

1. **Silent hallucinations & invented numbers** — the model cites `99.9%` or `$49` when the retrieved context says `99.5%` or `$79`.
2. **Prompt injection & system-prompt leaks** — untrusted user inputs or retrieved documents hijack instructions or exfiltrate internal markers.
3. **PII & secret leakage** — emails, SSNs, Luhn-valid credit cards, API keys (`sk-`, `ghp_`, `AKIA`, `AIza`), or JWTs slip into responses.
4. **Silent regressions on prompt/model edits** — pass rate drops, JSON breaks, or cost/latency spikes after a "small" prompt tweak.

`llmgate` catches all four before merge with **deterministic offline checks**, **replay fixtures for CI**, and **zero-SDK HTTP adapters** for OpenAI, Ollama, Anthropic, and Gemini.

---

## Installation

```bash
pip install llmgate
```

For local development:

```bash
git clone https://github.com/dheerajc8073/llmgate.git
cd llmgate
pip install -e ".[dev]"
```

---

## 30-Second Quickstart

Scaffold a starter suite, cases, replay fixture, and GitHub Actions workflow:

```bash
llmgate init .
llmgate run llmgate.yaml
```

Or run the included example suites right away:

```bash
llmgate run examples/rag_groundedness.yaml
llmgate run examples/security_guardrails.yaml
```

Quick single-shot guardrail check on any text output:

```bash
llmgate check-text \
  --output "Our SLA guarantees 99.95% uptime." \
  --context "Enterprise SLA guarantees 99.95% monthly uptime." \
  --check groundedness \
  --check no_pii \
  --check no_secrets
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

## Regression Gating (`llmgate diff`)

Save a verified run as your baseline and fail CI if a newer run regresses in pass rate, individual case outcomes, cost, or p95 latency:

```bash
llmgate run llmgate.yaml --report baseline.json
# After editing prompts or switching models:
llmgate run llmgate.yaml --report current.json --baseline baseline.json
# Or compare two saved reports directly:
llmgate diff baseline.json current.json --max-pass-rate-drop 0.0 --max-cost-increase-pct 25
```

---

## Providers

| Provider | `--provider` / `provider.name` | Notes |
|---|---|---|
| Offline fixtures | `replay` | Deterministic CI runs using `responses.json`/`.jsonl` or `case.metadata.mock_output` |
| OpenAI / OpenAI-compatible | `openai`, `openai-compatible` | Uses `OPENAI_API_KEY` (override with `api_key_env` and `base_url`) |
| Local Ollama | `ollama` | Targets `http://localhost:11434/v1` with no API key required |
| Anthropic | `anthropic` | Uses `ANTHROPIC_API_KEY` against `/v1/messages` |
| Google Gemini | `gemini` | Uses `GEMINI_API_KEY` against `:generateContent` |
| Custom Python function | `CallableProvider` (SDK) | Wrap any RAG chain, agent, or Python callable directly |

---

## Python SDK (for `pytest` or scripts)

```python
from llmgate import CallableProvider, Case, EvalSuite, GateThresholds, CheckSpec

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

## CI Output Formats

- `--report report.json` — full structured JSON report for archiving and `llmgate diff`
- `--junit junit.xml` — JUnit XML for GitHub Actions / GitLab / Jenkins test result tabs
- `--markdown summary.md` — Markdown table ready for `$GITHUB_STEP_SUMMARY`

---

## License

[MIT](LICENSE)

import io
import json
import urllib.request

from llmgate.models import Case
from llmgate.providers import CallableProvider, ReplayProvider, build_provider


class _FakeHTTPResp:
    def __init__(self, payload: dict) -> None:
        self._buf = io.BytesIO(json.dumps(payload).encode("utf-8"))

    def read(self) -> bytes:
        return self._buf.read()

    def __enter__(self):
        return self

    def __exit__(self, *args) -> None:
        return None


def test_replay_provider_dict_and_jsonl(tmp_path):
    jsonl = tmp_path / "resp.jsonl"
    jsonl.write_text(
        json.dumps({"id": "c1", "output": "hello", "latency_ms": 12.5, "input_tokens": 5}) + "\n",
        encoding="utf-8",
    )
    p = ReplayProvider(responses_file=jsonl)
    r1 = p.generate(Case(id="c1", prompt="hi"))
    assert r1.output == "hello"
    assert r1.latency_ms == 12.5

    r2 = p.generate(Case(id="c2", prompt="hi", metadata={"mock_output": "from-meta"}))
    assert r2.output == "from-meta"


def test_callable_provider():
    p = CallableProvider(lambda c: f"echo:{c.prompt}", model="fn-1")
    resp = p.generate(Case(id="c1", prompt="ping"))
    assert resp.output == "echo:ping"
    assert resp.model == "fn-1"


def test_http_providers_mocked(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")

    def fake_urlopen(req, timeout=60):
        url = req.full_url
        if "chat/completions" in url:
            return _FakeHTTPResp(
                {
                    "model": "gpt-4o-mini",
                    "choices": [{"message": {"content": "openai-ok"}}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 50},
                }
            )
        if "/v1/messages" in url:
            return _FakeHTTPResp(
                {
                    "model": "claude-sonnet-4",
                    "content": [{"type": "text", "text": "anthropic-ok"}],
                    "usage": {"input_tokens": 20, "output_tokens": 10},
                }
            )
        return _FakeHTTPResp(
            {
                "candidates": [{"content": {"parts": [{"text": "gemini-ok"}]}}],
                "usageMetadata": {"promptTokenCount": 15, "candidatesTokenCount": 5},
            }
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    case = Case(id="c1", prompt="hello", system_prompt="be concise")
    assert build_provider("openai", model="gpt-4o-mini").generate(case).output == "openai-ok"
    anthropic_resp = build_provider("anthropic", model="claude-sonnet-4").generate(case)
    assert anthropic_resp.output == "anthropic-ok"
    assert build_provider("gemini", model="gemini-2.5-flash").generate(case).output == "gemini-ok"


def test_replay_provider_json_list_and_errors(tmp_path):
    import pytest

    json_list = tmp_path / "list.json"
    json_list.write_text(json.dumps([{"id": "x1", "output": "list-ok"}]), encoding="utf-8")
    p = ReplayProvider(responses_file=json_list)
    assert p.generate(Case(id="x1", prompt="hi")).output == "list-ok"

    with pytest.raises(KeyError, match="No replay response found"):
        p.generate(Case(id="missing", prompt="hi"))

    bad_jsonl = tmp_path / "bad.jsonl"
    bad_jsonl.write_text('{"output": "missing-id"}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="must be an object with 'id'"):
        ReplayProvider(responses_file=bad_jsonl)


def test_openai_provider_validates_timeout_and_empty_choices(monkeypatch):
    import pytest

    with pytest.raises(ValueError, match="timeout_s must be positive"):
        build_provider("openai", model="gpt-4o-mini", timeout_s=0)

    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda req, timeout=60: _FakeHTTPResp({"choices": []}),
    )
    with pytest.raises(RuntimeError, match="missing non-empty 'choices'"):
        build_provider("openai", model="gpt-4o-mini").generate(Case(id="c1", prompt="hi"))

    with pytest.raises(ValueError, match="timeout_s must be positive"):
        build_provider("anthropic", model="claude-sonnet-4", timeout_s=-1)
    with pytest.raises(ValueError, match="timeout_s must be positive"):
        build_provider("gemini", model="gemini-2.5-flash", timeout_s=0)

    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda req, timeout=60: _FakeHTTPResp({"candidates": [{"content": None}]}),
    )
    assert build_provider("gemini", model="gemini-2.5-flash").generate(
        Case(id="c1", prompt="hi")
    ).output == ""


def test_http_providers_error_paths_and_factory(monkeypatch):
    import urllib.error

    import pytest

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    p = build_provider("openai", model="gpt-4o-mini")
    with pytest.raises(RuntimeError, match="Missing API key"):
        p.generate(Case(id="e1", prompt="hi"))

    monkeypatch.setenv("OPENAI_API_KEY", "test-key")

    def raise_url_error(req, timeout=60):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(urllib.request, "urlopen", raise_url_error)
    with pytest.raises(RuntimeError, match="Network error"):
        p.generate(Case(id="e2", prompt="hi"))

    with pytest.raises(ValueError, match="Unsupported provider"):
        build_provider("unknown-provider")


def test_http_providers_reject_invalid_timeouts_urls_and_whitespace_keys(monkeypatch):
    import pytest

    for bad_timeout in (True, float("nan"), float("inf")):
        with pytest.raises(ValueError, match="timeout_s must be positive"):
            build_provider("openai", model="gpt-4o-mini", timeout_s=bad_timeout)

    for bad_url in ("file:///etc/passwd", "not-a-url", "ftp://example.com"):
        with pytest.raises(ValueError, match="valid http\\(s\\) URL"):
            build_provider("anthropic", model="claude-sonnet-4", base_url=bad_url)

    monkeypatch.setenv("OPENAI_API_KEY", "   ")
    with pytest.raises(RuntimeError, match="Missing API key"):
        build_provider("openai", model="gpt-4o-mini").generate(Case(id="e3", prompt="hi"))

    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setattr(
        urllib.request,
        "urlopen",
        lambda req, timeout=60: _FakeHTTPResp(
            {"content": ["bad-entry", {"type": "text", "text": "ok"}], "usage": None}
        ),
    )
    resp = build_provider("anthropic", model="claude-sonnet-4").generate(
        Case(id="e4", prompt="hi")
    )
    assert resp.output == "ok"
    assert resp.input_tokens == 0


def test_replay_provider_rejects_invalid_metrics_and_blank_ids(tmp_path):
    import pytest

    blank_id = tmp_path / "blank.jsonl"
    blank_id.write_text('{"id": "   ", "output": "x"}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="must be an object with 'id'"):
        ReplayProvider(responses_file=blank_id)

    p_bad_lat = ReplayProvider(responses={"c1": {"output": "ok", "latency_ms": float("nan")}})
    with pytest.raises(ValueError, match="latency_ms"):
        p_bad_lat.generate(Case(id="c1", prompt="hi"))

    p_bool_tok = ReplayProvider(responses={"c1": {"output": "ok", "input_tokens": True}})
    with pytest.raises(ValueError, match="input_tokens"):
        p_bool_tok.generate(Case(id="c1", prompt="hi"))

    p_neg_cost = ReplayProvider(responses={"c1": {"output": "ok", "cost_usd": -0.01}})
    with pytest.raises(ValueError, match="cost_usd"):
        p_neg_cost.generate(Case(id="c1", prompt="hi"))


def test_http_providers_reject_blank_models_and_non_object_json(monkeypatch) -> None:
    import pytest

    for prov in ("openai", "anthropic", "gemini"):
        with pytest.raises(ValueError, match="model must be a non-empty string"):
            build_provider(prov, model="   ")

    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")

    class _RawResp:
        def __init__(self, payload) -> None:
            self._buf = io.BytesIO(json.dumps(payload).encode("utf-8"))

        def read(self) -> bytes:
            return self._buf.read()

        def __enter__(self):
            return self

        def __exit__(self, *args) -> None:
            return None

    for non_dict in ([], "error", None):
        monkeypatch.setattr(
            urllib.request,
            "urlopen",
            lambda req, timeout=60, body=non_dict: _RawResp(body),
        )
        for prov, model in (
            ("openai", "gpt-4o-mini"),
            ("anthropic", "claude-sonnet-4"),
            ("gemini", "gemini-2.5-flash"),
        ):
            with pytest.raises(RuntimeError, match="Expected JSON object response"):
                build_provider(prov, model=model).generate(Case(id="nd", prompt="hi"))


def test_http_providers_handle_null_usage_and_malformed_blocks(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")

    def fake_urlopen(req, timeout=60):
        url = req.full_url
        if "chat/completions" in url:
            return _FakeHTTPResp(
                {
                    "model": None,
                    "choices": [{"message": {"content": None}}],
                    "usage": {"prompt_tokens": None, "completion_tokens": -5},
                }
            )
        if "/v1/messages" in url:
            return _FakeHTTPResp(
                {
                    "model": None,
                    "content": "not-a-list",
                    "usage": {"input_tokens": True, "output_tokens": "bad"},
                }
            )
        return _FakeHTTPResp(
            {
                "candidates": [{"content": {"parts": ["bad", {"text": None}, {"text": "ok"}]}}],
                "usageMetadata": {"promptTokenCount": None, "candidatesTokenCount": "7"},
            }
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    case = Case(id="edge", prompt="hi")

    openai_resp = build_provider("openai", model="gpt-4o-mini").generate(case)
    assert openai_resp.output == ""
    assert openai_resp.model == "gpt-4o-mini"
    assert openai_resp.input_tokens == 0
    assert openai_resp.output_tokens == 0
    assert openai_resp.cost_usd == 0.0

    anthropic_resp = build_provider("anthropic", model="claude-sonnet-4").generate(case)
    assert anthropic_resp.output == ""
    assert anthropic_resp.model == "claude-sonnet-4"
    assert anthropic_resp.input_tokens == 0
    assert anthropic_resp.output_tokens == 0

    gemini_resp = build_provider("gemini", model="gemini-2.5-flash").generate(case)
    assert gemini_resp.output == "ok"
    assert gemini_resp.input_tokens == 0
    assert gemini_resp.output_tokens == 7



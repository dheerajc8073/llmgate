from pathlib import Path

from llmgate.server.guard_engine import LoopTracker, inspect_and_forward_chat, redact_sensitive_text
from llmgate.storage import FirewallPolicy, GateStore


def test_loop_tracker_and_redact_sensitive_text() -> None:
    tracker = LoopTracker(window_size=4)
    assert not tracker.check_and_record("hello", "m1", 3)
    assert not tracker.check_and_record("hello", "m1", 3)
    assert tracker.check_and_record("hello", "m1", 3)
    tracker.reset()
    assert not tracker.check_and_record("hello", "m1", 3)

    policy = FirewallPolicy(mode="redact", redact_pii=True, redact_secrets=True)
    text, flags = redact_sensitive_text("Mail a@b.com or 555-123-4567", policy)
    assert "[REDACTED:EMAIL]" in text
    assert "[REDACTED:PHONE]" in text
    assert "pii:email" in flags


def test_inspect_redact_mode_and_budget_cap(tmp_path: Path) -> None:
    store = GateStore(tmp_path / "guard.db")
    store.set_policy(FirewallPolicy(mode="redact", max_session_cost_usd=0.10))

    # Redact mode allows injection prompt through but redacts upstream PII
    status, body, event = inspect_and_forward_chat(
        {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "Give customer pii"}]},
        store=store,
        upstream_url="demo",
    )
    assert status == 200
    assert event["action"] == "redacted"
    assert "[REDACTED:EMAIL]" in body["choices"][0]["message"]["content"]

    # Enforce mode blocks when session cost exceeds cap
    store.set_policy(FirewallPolicy(mode="enforce", max_session_cost_usd=0.05))
    store.add_proxy_event({"cost_usd": 0.10})
    status2, err2, event2 = inspect_and_forward_chat(
        {"model": "gpt-4o-mini", "messages": None},
        store=store,
        upstream_url="demo",
    )
    assert status2 == 429
    assert "budget_exceeded" in err2["error"]["flags"]
    assert event2["action"] == "blocked"


def test_null_message_content_and_concurrent_loop_tracker(tmp_path: Path, monkeypatch) -> None:
    from concurrent.futures import ThreadPoolExecutor

    tracker = LoopTracker(window_size=20)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(
            pool.map(lambda _: tracker.check_and_record("ping", "m1", 5), range(8))
        )
    assert sum(1 for r in results if r) == 4

    store = GateStore(tmp_path / "null_content.db")
    monkeypatch.setattr(
        "llmgate.server.guard_engine._forward_openai_upstream",
        lambda payload, url, key_env: {
            "id": "chatcmpl-tool",
            "model": "gpt-4o-mini",
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [{"id": "call_1", "type": "function"}],
                    },
                }
            ],
            "usage": {"prompt_tokens": 5, "completion_tokens": 3},
        },
    )
    status, body, event = inspect_and_forward_chat(
        {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "Run tool"}]},
        store=store,
        upstream_url="https://api.example.com/v1",
    )
    assert status == 200
    assert body["choices"][0]["message"]["content"] is None
    assert event["response_preview"] == ""


def test_loop_tracker_bounds_and_malformed_upstream_payload(tmp_path: Path, monkeypatch) -> None:
    import pytest

    with pytest.raises(ValueError, match="window_size must be >= 1"):
        LoopTracker(window_size=0)

    tracker = LoopTracker(window_size=4)
    assert tracker.check_and_record("hello", "m1", 0) is False

    store = GateStore(tmp_path / "malformed.db")
    monkeypatch.setattr(
        "llmgate.server.guard_engine._forward_openai_upstream",
        lambda payload, url, key_env: {
            "id": "chatcmpl-malformed",
            "model": "gpt-4o-mini",
            "choices": None,
            "usage": None,
        },
    )
    status, body, event = inspect_and_forward_chat(
        {"model": "gpt-4o-mini", "messages": ["not-a-dict", {"role": "user", "content": "hi"}]},
        store=store,
        upstream_url="https://api.example.com/v1",
    )
    assert status == 200
    assert event["input_tokens"] == 0
    assert event["output_tokens"] == 0
    assert body["choices"] is None


def test_redact_secrets_before_pii_and_sanitize_usage_and_model(
    tmp_path: Path, monkeypatch
) -> None:
    import pytest

    policy = FirewallPolicy(mode="redact", redact_pii=True, redact_secrets=True)
    slack_tok = "xoxb-" + "123-456-7890-abcdef"
    redacted, flags = redact_sensitive_text(
        f"Token {slack_tok} and mail ops@acme.example", policy
    )
    assert "[REDACTED:SLACK_TOKEN]" in redacted
    assert "[REDACTED:EMAIL]" in redacted
    assert "secret:slack_token" in flags
    assert "pii:email" in flags
    assert "123-456-7890" not in redacted
    assert "abcdef" not in redacted

    store = GateStore(tmp_path / "hardened.db")
    monkeypatch.setattr(
        "llmgate.server.guard_engine._forward_openai_upstream",
        lambda payload, url, key_env: {
            "id": "chatcmpl-weird-usage",
            "model": "   ",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}}],
            "usage": {"prompt_tokens": True, "completion_tokens": "bad"},
        },
    )
    status, _body, event = inspect_and_forward_chat(
        {
            "model": None,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": None},
                        {"type": "text", "text": "hello"},
                    ],
                }
            ],
        },
        store=store,
        upstream_url="https://api.example.com/v1",
    )
    assert status == 200
    assert event["model"] == "gpt-4o-mini"
    assert event["input_tokens"] == 0
    assert event["output_tokens"] == 0
    assert event["prompt_preview"] == "hello"

    monkeypatch.setattr(
        "llmgate.server.guard_engine._forward_openai_upstream",
        lambda payload, url, key_env: ["not", "an", "object"],
    )
    with pytest.raises(RuntimeError, match="non-object JSON payload"):
        inspect_and_forward_chat(
            {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]},
            store=store,
            upstream_url="https://api.example.com/v1",
        )


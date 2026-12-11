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

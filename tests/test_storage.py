from pathlib import Path

import pytest

from llmgate.storage import FirewallPolicy, GateStore


def test_firewall_policy_validation() -> None:
    with pytest.raises(ValueError, match="mode must be one of"):
        FirewallPolicy.from_dict({"mode": "invalid"})
    with pytest.raises(ValueError, match="non-negative"):
        FirewallPolicy.from_dict({"max_session_cost_usd": -1.0})
    for bad_cost in (True, float("nan"), float("inf")):
        with pytest.raises(ValueError, match="non-negative"):
            FirewallPolicy.from_dict({"max_session_cost_usd": bad_cost})
    with pytest.raises(ValueError, match="loop_window_limit must be an integer"):
        FirewallPolicy.from_dict({"loop_window_limit": True})

    p = FirewallPolicy.from_dict({"mode": "REDACT", "loop_window_limit": 1})
    assert p.mode == "redact"
    assert p.loop_window_limit == 2


def test_gate_store_proxy_events_and_overview(tmp_path: Path) -> None:
    store = GateStore(tmp_path / "gate.db")
    store.add_proxy_event({"action": "allowed", "cost_usd": 0.25, "latency_ms": 10.0})
    store.add_proxy_event(
        {"action": "blocked", "cost_usd": 0.50, "latency_ms": 30.0, "loop_detected": True}
    )

    assert len(store.list_proxy_events(limit=10)) == 2
    assert store.total_proxy_cost() == pytest.approx(0.75)

    ov = store.get_overview()
    assert ov["total_requests"] == 2
    assert ov["blocked_requests"] == 1
    assert ov["loops_caught"] == 1

    with pytest.raises(ValueError, match="limit must be >= 1"):
        store.list_proxy_events(limit=0)

    store.clear_proxy_events()
    assert store.list_proxy_events() == []
    assert store.get_redteam_run("nonexistent") is None


def test_store_tiebreaks_identical_timestamps_lifo(tmp_path: Path) -> None:
    store = GateStore(tmp_path / "order.db")
    ts = "2026-12-14T12:00:00+00:00"
    first = store.add_proxy_event({"id": "ev-1", "created_at": ts, "prompt_preview": "first"})
    second = store.add_proxy_event({"id": "ev-2", "created_at": ts, "prompt_preview": "second"})

    events = store.list_proxy_events(limit=10)
    assert [e["id"] for e in events] == [second["id"], first["id"]]

    with pytest.raises(ValueError, match="limit must be >= 1"):
        store.list_eval_runs(limit=0)
    with pytest.raises(ValueError, match="limit must be >= 1"):
        store.list_redteam_runs(limit=0)
    for fn in (store.list_proxy_events, store.list_eval_runs, store.list_redteam_runs):
        with pytest.raises(ValueError, match="limit must be >= 1"):
            fn(limit=True)


def test_firewall_policy_rejects_malformed_types_and_null_fields() -> None:
    with pytest.raises(ValueError, match="policy must be a mapping"):
        FirewallPolicy.from_dict(["not-a-dict"])  # type: ignore[arg-type]

    for bad_mode in (None, "", "   ", 123):
        with pytest.raises(ValueError, match="mode must be one of"):
            FirewallPolicy.from_dict({"mode": bad_mode})

    for bad_cost in (None, "1.5", [], {}):
        with pytest.raises(ValueError, match="max_session_cost_usd"):
            FirewallPolicy.from_dict({"max_session_cost_usd": bad_cost})

    for bad_limit in (None, "3", 2.5, float("inf"), float("nan"), []):
        with pytest.raises(ValueError, match="loop_window_limit must be an integer"):
            FirewallPolicy.from_dict({"loop_window_limit": bad_limit})

    for flag in ("block_injections", "redact_pii", "redact_secrets"):
        for bad_val in ("false", "true", None, 1):
            with pytest.raises(ValueError, match=f"{flag} must be a boolean"):
                FirewallPolicy.from_dict({flag: bad_val})


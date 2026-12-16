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

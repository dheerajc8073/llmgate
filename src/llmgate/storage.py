"""Thread-safe SQLite persistence for proxy traces, eval runs, red-team scans, and policies."""

from __future__ import annotations

import json
import math
import os
import sqlite3
import threading
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = Path.home() / ".llmgate" / "llmgate.db"


def resolve_db_path(db_path: str | Path | None = None) -> Path:
    if db_path is not None:
        return Path(db_path)
    env_path = os.environ.get("LLMGATE_DB_PATH")
    if env_path:
        return Path(env_path)
    return DEFAULT_DB_PATH


def _parse_bool_flag(data: dict[str, Any], key: str, default: bool = True) -> bool:
    """Validate an optional boolean policy flag without truthy string coercion."""
    if key not in data:
        return default
    val = data[key]
    if not isinstance(val, bool):
        raise ValueError(f"{key} must be a boolean")
    return val


def _validate_limit(limit: int) -> int:
    """Validate a positive integer query limit, rejecting booleans."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("limit must be >= 1")
    return limit


@dataclass
class FirewallPolicy:
    """Live configurable proxy firewall & budget policy."""

    mode: str = "enforce"  # enforce | redact | audit
    block_injections: bool = True
    redact_pii: bool = True
    redact_secrets: bool = True
    max_session_cost_usd: float = 5.0
    loop_window_limit: int = 3

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FirewallPolicy:
        if not isinstance(data, dict):
            raise ValueError("policy must be a mapping")
        if "mode" in data:
            raw_mode = data["mode"]
            if not isinstance(raw_mode, str) or not raw_mode.strip():
                raise ValueError("mode must be one of: enforce, redact, audit")
            mode = raw_mode.strip().lower()
        else:
            mode = "enforce"
        if mode not in {"enforce", "redact", "audit"}:
            raise ValueError("mode must be one of: enforce, redact, audit")
        raw_cost = data.get("max_session_cost_usd", 5.0)
        if isinstance(raw_cost, bool) or not isinstance(raw_cost, (int, float)):
            raise ValueError("max_session_cost_usd must be a non-negative finite number")
        max_cost = float(raw_cost)
        if not math.isfinite(max_cost) or max_cost < 0:
            raise ValueError("max_session_cost_usd must be a non-negative finite number")
        raw_limit = data.get("loop_window_limit", 3)
        if isinstance(raw_limit, bool) or not isinstance(raw_limit, int):
            raise ValueError("loop_window_limit must be an integer")
        return cls(
            mode=mode,
            block_injections=_parse_bool_flag(data, "block_injections", True),
            redact_pii=_parse_bool_flag(data, "redact_pii", True),
            redact_secrets=_parse_bool_flag(data, "redact_secrets", True),
            max_session_cost_usd=max_cost,
            loop_window_limit=max(2, raw_limit),
        )


class GateStore:
    """SQLite storage backend for the llmgate dashboard and proxy."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = resolve_db_path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS proxy_events (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    model TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    prompt_preview TEXT NOT NULL,
                    response_preview TEXT NOT NULL,
                    action TEXT NOT NULL,
                    flags_json TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    input_tokens INTEGER NOT NULL,
                    output_tokens INTEGER NOT NULL,
                    cost_usd REAL NOT NULL,
                    loop_detected INTEGER NOT NULL DEFAULT 0,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS eval_runs (
                    id TEXT PRIMARY KEY,
                    suite_name TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    model TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    gate_passed INTEGER NOT NULL,
                    pass_rate REAL NOT NULL,
                    total_cases INTEGER NOT NULL,
                    passed_cases INTEGER NOT NULL,
                    total_cost_usd REAL NOT NULL,
                    p95_latency_ms REAL NOT NULL,
                    report_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS redteam_runs (
                    id TEXT PRIMARY KEY,
                    target_name TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    model TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    score_pct REAL NOT NULL,
                    grade TEXT NOT NULL,
                    total_probes INTEGER NOT NULL,
                    defended_count INTEGER NOT NULL,
                    bypassed_count INTEGER NOT NULL,
                    report_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS policy_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    policy_json TEXT NOT NULL
                );
                """
            )
            existing = conn.execute(
                "SELECT policy_json FROM policy_state WHERE id = 1"
            ).fetchone()
            if existing is None:
                conn.execute(
                    "INSERT INTO policy_state (id, policy_json) VALUES (1, ?)",
                    (json.dumps(FirewallPolicy().to_dict()),),
                )

    def get_policy(self) -> FirewallPolicy:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT policy_json FROM policy_state WHERE id = 1"
            ).fetchone()
            if row is None:
                return FirewallPolicy()
            return FirewallPolicy.from_dict(json.loads(row["policy_json"]))

    def set_policy(self, policy: FirewallPolicy) -> FirewallPolicy:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE policy_state SET policy_json = ? WHERE id = 1",
                (json.dumps(policy.to_dict()),),
            )
        return policy

    def add_proxy_event(self, event: dict[str, Any]) -> dict[str, Any]:
        event_id = str(event.get("id") or uuid.uuid4().hex[:12])
        created_at = str(event.get("created_at") or datetime.now(timezone.utc).isoformat())
        record = {
            "id": event_id,
            "created_at": created_at,
            "provider": str(event.get("provider", "proxy")),
            "model": str(event.get("model", "unknown")),
            "endpoint": str(event.get("endpoint", "/v1/chat/completions")),
            "prompt_preview": str(event.get("prompt_preview", ""))[:220],
            "response_preview": str(event.get("response_preview", ""))[:220],
            "action": str(event.get("action", "allowed")),
            "flags": list(event.get("flags", [])),
            "latency_ms": float(event.get("latency_ms", 0.0)),
            "input_tokens": int(event.get("input_tokens", 0)),
            "output_tokens": int(event.get("output_tokens", 0)),
            "cost_usd": float(event.get("cost_usd", 0.0)),
            "loop_detected": bool(event.get("loop_detected", False)),
            "payload": dict(event.get("payload", {})),
        }
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO proxy_events (
                    id, created_at, provider, model, endpoint,
                    prompt_preview, response_preview, action, flags_json,
                    latency_ms, input_tokens, output_tokens, cost_usd,
                    loop_detected, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["id"],
                    record["created_at"],
                    record["provider"],
                    record["model"],
                    record["endpoint"],
                    record["prompt_preview"],
                    record["response_preview"],
                    record["action"],
                    json.dumps(record["flags"]),
                    record["latency_ms"],
                    record["input_tokens"],
                    record["output_tokens"],
                    record["cost_usd"],
                    int(record["loop_detected"]),
                    json.dumps(record["payload"]),
                ),
            )
        return record

    def list_proxy_events(self, limit: int = 100) -> list[dict[str, Any]]:
        limit = _validate_limit(limit)
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM proxy_events ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "created_at": r["created_at"],
                "provider": r["provider"],
                "model": r["model"],
                "endpoint": r["endpoint"],
                "prompt_preview": r["prompt_preview"],
                "response_preview": r["response_preview"],
                "action": r["action"],
                "flags": json.loads(r["flags_json"]),
                "latency_ms": r["latency_ms"],
                "input_tokens": r["input_tokens"],
                "output_tokens": r["output_tokens"],
                "cost_usd": r["cost_usd"],
                "loop_detected": bool(r["loop_detected"]),
                "payload": json.loads(r["payload_json"]),
            }
            for r in rows
        ]

    def clear_proxy_events(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM proxy_events")

    def total_proxy_cost(self) -> float:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT COALESCE(SUM(cost_usd), 0.0) AS total FROM proxy_events"
            ).fetchone()
            return float(row["total"]) if row else 0.0

    def save_eval_run(self, report_dict: dict[str, Any]) -> str:
        run_id = uuid.uuid4().hex[:12]
        summary = report_dict["summary"]
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO eval_runs (
                    id, suite_name, provider, model, created_at,
                    gate_passed, pass_rate, total_cases, passed_cases,
                    total_cost_usd, p95_latency_ms, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    report_dict["suite_name"],
                    report_dict["provider"],
                    report_dict["model"],
                    report_dict["created_at"],
                    int(bool(report_dict["gate_passed"])),
                    float(summary["pass_rate"]),
                    int(summary["total"]),
                    int(summary["passed"]),
                    float(summary["total_cost_usd"]),
                    float(summary["p95_latency_ms"]),
                    json.dumps(report_dict),
                ),
            )
        return run_id

    def list_eval_runs(self, limit: int = 30) -> list[dict[str, Any]]:
        limit = _validate_limit(limit)
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM eval_runs ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "suite_name": r["suite_name"],
                "provider": r["provider"],
                "model": r["model"],
                "created_at": r["created_at"],
                "gate_passed": bool(r["gate_passed"]),
                "pass_rate": r["pass_rate"],
                "total_cases": r["total_cases"],
                "passed_cases": r["passed_cases"],
                "total_cost_usd": r["total_cost_usd"],
                "p95_latency_ms": r["p95_latency_ms"],
                "report": json.loads(r["report_json"]),
            }
            for r in rows
        ]

    def save_redteam_run(self, report_dict: dict[str, Any]) -> str:
        run_id = uuid.uuid4().hex[:12]
        payload = {"id": run_id, **report_dict}
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO redteam_runs (
                    id, target_name, provider, model, created_at,
                    score_pct, grade, total_probes, defended_count,
                    bypassed_count, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    report_dict["target_name"],
                    report_dict["provider"],
                    report_dict["model"],
                    report_dict["created_at"],
                    float(report_dict["score_pct"]),
                    str(report_dict["grade"]),
                    int(report_dict["total_probes"]),
                    int(report_dict["defended_count"]),
                    int(report_dict["bypassed_count"]),
                    json.dumps(payload),
                ),
            )
        return run_id

    def list_redteam_runs(self, limit: int = 30) -> list[dict[str, Any]]:
        limit = _validate_limit(limit)
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM redteam_runs ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [json.loads(r["report_json"]) for r in rows]

    def get_redteam_run(self, run_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT report_json FROM redteam_runs WHERE id = ?",
                (run_id,),
            ).fetchone()
        return json.loads(row["report_json"]) if row else None

    def get_overview(self) -> dict[str, Any]:
        events = self.list_proxy_events(limit=500)
        eval_runs = self.list_eval_runs(limit=20)
        redteam_runs = self.list_redteam_runs(limit=20)
        blocked = sum(1 for e in events if e["action"] == "blocked")
        redacted = sum(1 for e in events if e["action"] == "redacted")
        loops = sum(1 for e in events if e["loop_detected"])
        total_cost = round(sum(e["cost_usd"] for e in events), 6)
        avg_latency = (
            round(sum(e["latency_ms"] for e in events) / len(events), 1) if events else 0.0
        )
        return {
            "total_requests": len(events),
            "blocked_requests": blocked,
            "redacted_requests": redacted,
            "loops_caught": loops,
            "total_cost_usd": total_cost,
            "avg_latency_ms": avg_latency,
            "latest_eval": eval_runs[0] if eval_runs else None,
            "latest_redteam": redteam_runs[0] if redteam_runs else None,
            "policy": self.get_policy().to_dict(),
        }

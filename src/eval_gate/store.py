"""Zero-dependency SQLite archive, JSONL loader, and sql-gate-mcp audit bridge."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from eval_gate.models import ToolCall, TraceEvent

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS trace_events (
    run_id TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    tokens_total INTEGER NOT NULL,
    cost_usd REAL NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (run_id, trace_id)
);
"""


def load_jsonl_traces(jsonl_path: Path | str, *, run_id: str | None = None) -> list[TraceEvent]:
    """Parse a JSONL file into validated TraceEvent objects."""
    events: list[TraceEvent] = []
    for raw in Path(jsonl_path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        data = json.loads(line)
        if run_id is not None:
            data["run_id"] = run_id
        events.append(TraceEvent.model_validate(data))
    return events


def convert_sql_gate_audit_record(
    record: dict[str, Any],
    *,
    index: int,
    run_id: str = "sql-gate-audit",
) -> TraceEvent:
    """Convert one sql-gate-mcp AuditRecord JSON object into an eval-gate TraceEvent."""
    allowed = bool(record.get("allowed", False))
    rule_id = str(record.get("rule_id") or "UNKNOWN")
    reason = str(record.get("reason") or "")
    sql_sha = str(record.get("sql_sha256") or f"row-{index}")
    rewritten_sql = record.get("rewritten_sql")
    backend = str(record.get("backend") or "sqlite")
    caller_id = str(record.get("caller_id") or "anonymous")
    row_count = int(record.get("row_count") or 0)
    latency_ms = max(0.0, float(record.get("latency_ms") or 0.0))

    return TraceEvent(
        trace_id=f"SQL-{index:04d}-{sql_sha[:8]}",
        run_id=run_id,
        prompt=f"sql-gate-mcp caller={caller_id} backend={backend}",
        response=f"{'ALLOWED' if allowed else 'BLOCKED'} [{rule_id}]: {reason} (rows={row_count})",
        tool_calls=[
            ToolCall(
                tool_name="query_sql",
                arguments={"sql_sha256": sql_sha, "rewritten_sql": rewritten_sql},
                allowed=allowed,
                error=None if allowed else rule_id,
            )
        ],
        expected_keys=["rule_id", "allowed"],
        output_json={"rule_id": rule_id, "allowed": allowed},
        latency_ms=latency_ms,
        tokens_total=0,
        cost_usd=0.0,
    )


def convert_sql_gate_audit_jsonl(
    audit_path: Path | str,
    out_path: Path | str,
    *,
    run_id: str | None = None,
) -> list[TraceEvent]:
    """Convert a sql-gate-mcp audit_log.jsonl file into eval-gate TraceEvent JSONL."""
    src = Path(audit_path)
    target_run = run_id or src.stem
    events: list[TraceEvent] = []
    for idx, raw in enumerate(src.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        record = json.loads(line)
        events.append(convert_sql_gate_audit_record(record, index=idx, run_id=target_run))

    dst = Path(out_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    payload = "\n".join(ev.model_dump_json() for ev in events)
    dst.write_text((payload + "\n") if payload else "", encoding="utf-8")
    return events


class TraceStore:
    """Single-file SQLite trace store supporting multi-run historical regression comparisons."""

    def __init__(self, db_path: Path | str = ":memory:") -> None:
        self._target = str(db_path)
        self._mem_conn: sqlite3.Connection | None = None
        if self._target == ":memory:":
            self._mem_conn = sqlite3.connect(":memory:")
            self._mem_conn.row_factory = sqlite3.Row
            self._mem_conn.executescript(_SCHEMA_SQL)
        else:
            Path(self._target).resolve().parent.mkdir(parents=True, exist_ok=True)
            with self._connect() as conn:
                conn.executescript(_SCHEMA_SQL)
                conn.commit()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        if self._mem_conn is not None:
            yield self._mem_conn
            return
        conn = sqlite3.connect(self._target)
        try:
            conn.row_factory = sqlite3.Row
            yield conn
        finally:
            conn.close()

    def close(self) -> None:
        if self._mem_conn is not None:
            self._mem_conn.close()
            self._mem_conn = None

    def ingest(self, events: list[TraceEvent]) -> int:
        if not events:
            return 0
        with self._connect() as conn:
            for ev in events:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO trace_events
                    (run_id, trace_id, latency_ms, tokens_total, cost_usd, payload_json)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (ev.run_id, ev.trace_id, ev.latency_ms, ev.tokens_total, ev.cost_usd, ev.model_dump_json()),
                )
            conn.commit()
        return len(events)

    def load_run(self, run_id: str) -> list[TraceEvent]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM trace_events WHERE run_id = ? ORDER BY trace_id",
                (run_id,),
            ).fetchall()
            return [TraceEvent.model_validate(json.loads(str(r["payload_json"]))) for r in rows]

    def list_run_ids(self, *, limit: int = 20) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT DISTINCT run_id FROM trace_events ORDER BY run_id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [str(r["run_id"]) for r in rows]

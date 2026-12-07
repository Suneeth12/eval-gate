"""Zero-dependency SQLite archive for JSONL agent trace runs."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path

from eval_gate.models import TraceEvent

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

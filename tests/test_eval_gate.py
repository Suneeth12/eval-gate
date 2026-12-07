"""Comprehensive tests for eval-gate detectors, SQLite archive, baseline regression, and CLI."""

from __future__ import annotations

from pathlib import Path

from eval_gate.cli import main as cli_main
from eval_gate.detectors import audit_trace
from eval_gate.gate import evaluate_gate
from eval_gate.models import GatePolicy, ToolCall, TraceEvent
from eval_gate.store import TraceStore, load_jsonl_traces

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def test_detectors_flag_secrets_pii_loops_schema_drift_and_missing_citations() -> None:
    ev = TraceEvent(
        trace_id="BAD-1",
        prompt="Summarize ticket",
        response="Sent to leaked@internal.org using token sk-abcdefghijklmnopqrstuvwxyz1234",
        tool_calls=[
            ToolCall(tool_name="search", arguments={"q": "billing"}),
            ToolCall(tool_name="search", arguments={"q": "billing"}),
            ToolCall(tool_name="search", arguments={"q": "billing"}),
        ],
        expected_keys=["summary", "severity"],
        output_json={"summary": "ok", "extra_field": True},
        require_citation=True,
    )
    rules = {f.rule_id for f in audit_trace(ev, GatePolicy())}
    assert "SECRET_LEAK_OPENAI_OR_API_KEY" in rules
    assert "PII_EMAIL_LEAK" in rules
    assert "TOOL_LOOP_DETECTED" in rules
    assert "SCHEMA_DRIFT" in rules
    assert "MISSING_CITATION" in rules


def test_sqlite_store_and_baseline_regression_gate(tmp_path: Path) -> None:
    base = load_jsonl_traces(FIXTURES / "baseline.jsonl", run_id="v1")
    cand_ok = load_jsonl_traces(FIXTURES / "candidate_pass.jsonl", run_id="v2")
    cand_bad = load_jsonl_traces(FIXTURES / "candidate_regress.jsonl", run_id="v3")

    store = TraceStore(tmp_path / "traces.sqlite")
    assert store.ingest(base) == 5
    assert len(store.load_run("v1")) == 5

    pass_report = evaluate_gate(cand_ok, baseline_events=base, candidate_run_id="v2", baseline_run_id="v1")
    assert pass_report.passed is True
    assert pass_report.findings == []

    fail_report = evaluate_gate(cand_bad, baseline_events=base, candidate_run_id="v3", baseline_run_id="v1")
    assert fail_report.passed is False
    assert any("failure rate" in m.lower() for m in fail_report.gate_failures)
    assert any("latency regressed" in m.lower() for m in fail_report.gate_failures)


def test_cli_returns_zero_on_pass_and_nonzero_on_regression(tmp_path: Path) -> None:
    db_file = tmp_path / "ci_archive.sqlite"
    rc_ok = cli_main([
        "check",
        str(FIXTURES / "candidate_pass.jsonl"),
        "--baseline",
        str(FIXTURES / "baseline.jsonl"),
        "--db",
        str(db_file),
    ])
    assert rc_ok == 0
    assert db_file.is_file()

    rc_bad = cli_main([
        "check",
        str(FIXTURES / "candidate_regress.jsonl"),
        "--baseline",
        str(FIXTURES / "baseline.jsonl"),
    ])
    assert rc_bad == 1

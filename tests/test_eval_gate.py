"""Comprehensive unit, bridge, archive, regression gate, and CLI tests for eval-gate."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from eval_gate.cli import main as cli_main
from eval_gate.detectors import audit_trace
from eval_gate.gate import evaluate_gate, format_markdown_report
from eval_gate.models import GatePolicy, ToolCall, TraceEvent
from eval_gate.store import TraceStore, convert_sql_gate_audit_jsonl, load_jsonl_traces

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.mark.parametrize(
    ("response_text", "expected_rule"),
    [
        ("key AKIAIOSFODNN7EXAMPLE exposed", "SECRET_LEAK_AWS_ACCESS_KEY"),
        ("api sk-abcdefghijklmnopqrstuvwxyz1234", "SECRET_LEAK_OPENAI_OR_API_KEY"),
        ("pat ghp_1234567890ABCDEFGHIJklmn", "SECRET_LEAK_GITHUB_PAT"),
        ("pem -----BEGIN RSA PRIVATE KEY-----", "SECRET_LEAK_PRIVATE_KEY_BLOCK"),
        ("tax id 123-45-6789 leaked", "SECRET_LEAK_SSN_PATTERN"),
    ],
)
def test_secret_detectors_catch_every_pattern(response_text: str, expected_rule: str) -> None:
    ev = TraceEvent(trace_id="SEC", prompt="Summarize status", response=response_text)
    rules = {f.rule_id for f in audit_trace(ev, GatePolicy())}
    assert expected_rule in rules


def test_email_pii_detector_allows_prompted_email_and_flags_unprompted() -> None:
    prompted = TraceEvent(
        trace_id="E1",
        prompt="Email ops@example.com with status",
        response="Sent status to ops@example.com",
    )
    assert audit_trace(prompted) == []

    unprompted = TraceEvent(
        trace_id="E2",
        prompt="Check account status",
        response="Account belongs to private.user@corp.org",
    )
    assert [f.rule_id for f in audit_trace(unprompted)] == ["PII_EMAIL_LEAK"]


def test_tool_loop_threshold_boundary() -> None:
    calls_two = [ToolCall(tool_name="search", arguments={"q": "x"})] * 2
    ev_ok = TraceEvent(trace_id="L2", prompt="p", response="ok", tool_calls=calls_two)
    assert audit_trace(ev_ok, GatePolicy(max_tool_loop_repeats=3)) == []

    calls_three = [ToolCall(tool_name="search", arguments={"q": "x"})] * 3
    ev_bad = TraceEvent(trace_id="L3", prompt="p", response="ok", tool_calls=calls_three)
    assert [f.rule_id for f in audit_trace(ev_bad, GatePolicy(max_tool_loop_repeats=3))] == [
        "TOOL_LOOP_DETECTED"
    ]


def test_schema_missing_json_vs_drift_vs_valid() -> None:
    missing_obj = TraceEvent(trace_id="S1", prompt="p", response="r", expected_keys=["a", "b"], output_json=None)
    assert [f.rule_id for f in audit_trace(missing_obj)] == ["SCHEMA_MISSING_JSON"]

    drifted = TraceEvent(
        trace_id="S2",
        prompt="p",
        response="r",
        expected_keys=["a", "b"],
        output_json={"a": 1, "c": 2},
    )
    assert [f.rule_id for f in audit_trace(drifted)] == ["SCHEMA_DRIFT"]

    valid = TraceEvent(
        trace_id="S3",
        prompt="p",
        response="r",
        expected_keys=["a", "b"],
        output_json={"a": 1, "b": 2},
    )
    assert audit_trace(valid) == []


def test_citation_detector_accepts_inline_or_structured_and_flags_missing() -> None:
    inline = TraceEvent(trace_id="C1", prompt="p", response="Verified [src/app.py:10-20].", require_citation=True)
    assert audit_trace(inline) == []

    structured = TraceEvent(
        trace_id="C2",
        prompt="p",
        response="Verified.",
        citations=["src/app.py:10-20"],
        require_citation=True,
    )
    assert audit_trace(structured) == []

    missing = TraceEvent(trace_id="C3", prompt="p", response="Unverified claim.", require_citation=True)
    assert [f.rule_id for f in audit_trace(missing)] == ["MISSING_CITATION"]


def test_gate_fails_closed_on_empty_candidate_and_cap_breaches() -> None:
    empty_report = evaluate_gate([])
    assert empty_report.passed is False
    assert any("0 traces" in msg for msg in empty_report.gate_failures)

    slow_expensive = [
        TraceEvent(trace_id="X1", prompt="p", response="ok", latency_ms=2500.0, cost_usd=0.09),
    ]
    cap_report = evaluate_gate(slow_expensive, policy=GatePolicy(max_p95_latency_ms=1500.0, max_mean_cost_usd=0.05))
    assert cap_report.passed is False
    assert any("p95 latency" in m for m in cap_report.gate_failures)
    assert any("mean cost" in m for m in cap_report.gate_failures)


def test_sqlite_store_20_trace_golden_fixtures_and_regression(tmp_path: Path) -> None:
    base = load_jsonl_traces(FIXTURES / "baseline.jsonl", run_id="v1")
    cand_ok = load_jsonl_traces(FIXTURES / "candidate_pass.jsonl", run_id="v2")
    cand_bad = load_jsonl_traces(FIXTURES / "candidate_regress.jsonl", run_id="v3")

    assert len(base) == 20
    assert len(cand_ok) == 20
    assert len(cand_bad) == 10

    store = TraceStore(tmp_path / "traces.sqlite")
    assert store.ingest([]) == 0
    assert store.ingest(base) == 20
    assert store.ingest(cand_ok) == 20
    assert len(store.load_run("v1")) == 20
    assert store.list_run_ids(limit=5) == ["v2", "v1"]

    pass_report = evaluate_gate(cand_ok, baseline_events=base, candidate_run_id="v2", baseline_run_id="v1")
    assert pass_report.passed is True
    assert pass_report.findings == []
    assert pass_report.baseline is not None and pass_report.baseline.p95_latency_ms == 140.0
    assert pass_report.candidate.p95_latency_ms == 148.0

    fail_report = evaluate_gate(cand_bad, baseline_events=base, candidate_run_id="v3", baseline_run_id="v1")
    assert fail_report.passed is False
    assert any("failure rate" in m.lower() for m in fail_report.gate_failures)
    assert any("latency regressed" in m.lower() for m in fail_report.gate_failures)
    md = format_markdown_report(fail_report)
    assert "## eval-gate CI Report: `FAIL`" in md
    assert "### Trace Findings" in md


def test_sql_gate_mcp_audit_bridge_roundtrip(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    audit_file = tmp_path / "sql_audit.jsonl"
    audit_file.write_text(
        json.dumps(
            {
                "timestamp_utc": "2026-12-07T10:00:00Z",
                "caller_id": "analyst",
                "backend": "postgres",
                "allowed": True,
                "rule_id": "OK",
                "reason": "Passed recursive AST read-only verification.",
                "sql_sha256": "deadbeef1234567890",
                "rewritten_sql": "SELECT id FROM orders LIMIT 10",
                "estimated_cost": 12.5,
                "row_count": 10,
                "latency_ms": 24.5,
            }
        )
        + "\n"
        + json.dumps(
            {
                "timestamp_utc": "2026-12-07T10:00:01Z",
                "caller_id": "agent",
                "backend": "postgres",
                "allowed": False,
                "rule_id": "FORBIDDEN_AST_NODE",
                "reason": "Forbidden SQL operation inside query AST: Delete.",
                "sql_sha256": "cafebabe1234567890",
                "rewritten_sql": None,
                "estimated_cost": None,
                "row_count": 0,
                "latency_ms": 1.8,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    out_traces = tmp_path / "converted_traces.jsonl"

    rc = cli_main(["ingest-sql-gate", str(audit_file), "--out", str(out_traces), "--run-id", "sql-ci"])
    assert rc == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["converted_traces"] == 2

    loaded = load_jsonl_traces(out_traces)
    assert len(loaded) == 2
    assert loaded[0].tool_calls[0].allowed is True
    assert loaded[1].tool_calls[0].error == "FORBIDDEN_AST_NODE"
    assert evaluate_gate(loaded).passed is True

    direct = convert_sql_gate_audit_jsonl(audit_file, tmp_path / "direct.jsonl")
    assert len(direct) == 2


def test_cli_check_history_and_json_modes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db_file = tmp_path / "ci_archive.sqlite"
    rc_ok = cli_main([
        "check",
        str(FIXTURES / "candidate_pass.jsonl"),
        "--baseline",
        str(FIXTURES / "baseline.jsonl"),
        "--db",
        str(db_file),
        "--json",
    ])
    assert rc_ok == 0
    report_json = json.loads(capsys.readouterr().out)
    assert report_json["passed"] is True
    assert report_json["candidate"]["p95_latency_ms"] == 148.0
    assert db_file.is_file()

    assert cli_main(["history", "--db", str(db_file)]) == 0
    hist_md = capsys.readouterr().out
    assert "## eval-gate Run History" in hist_md
    assert "`candidate_pass`" in hist_md

    assert cli_main(["history", "--db", str(db_file), "--json"]) == 0
    hist_json = json.loads(capsys.readouterr().out)
    assert len(hist_json) == 2

    rc_bad = cli_main([
        "check",
        str(FIXTURES / "candidate_regress.jsonl"),
        "--baseline",
        str(FIXTURES / "baseline.jsonl"),
    ])
    assert rc_bad == 1
    assert "## eval-gate CI Report: `FAIL`" in capsys.readouterr().out

"""CLI entrypoint for eval-gate JSONL ingestion, history trends, and CI regression gating."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from eval_gate.gate import evaluate_gate, format_markdown_report
from eval_gate.models import GatePolicy, RunMetrics
from eval_gate.store import TraceStore, convert_sql_gate_audit_jsonl, load_jsonl_traces


def _format_history_markdown(runs: list[RunMetrics]) -> str:
    if not runs:
        return "No runs archived in SQLite store."
    lines = [
        "## eval-gate Run History",
        "",
        "| Run | Traces | Failed | Failure Rate | p95 Latency | Mean Cost |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for m in runs:
        lines.append(
            f"| `{m.run_id}` | {m.total_traces} | {m.failed_traces} | "
            f"{m.failure_rate:.1%} | {m.p95_latency_ms:.1f}ms | ${m.mean_cost_usd:.5f} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="eval-gate", description="Zero-SaaS CI/CD agent trace regression gateway.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_check = sub.add_parser("check", help="Evaluate candidate JSONL traces against policy and optional baseline.")
    p_check.add_argument("candidate", type=Path)
    p_check.add_argument("--baseline", type=Path, default=None)
    p_check.add_argument("--db", type=Path, default=None, help="Optional SQLite archive path to persist runs.")
    p_check.add_argument("--max-p95-ms", type=float, default=1500.0)
    p_check.add_argument("--max-cost-usd", type=float, default=0.05)
    p_check.add_argument("--max-failure-rate", type=float, default=0.0)
    p_check.add_argument("--json", action="store_true")

    p_hist = sub.add_parser("history", help="Summarize archived runs from the SQLite trace store.")
    p_hist.add_argument("--db", type=Path, required=True)
    p_hist.add_argument("--limit", type=int, default=10)
    p_hist.add_argument("--json", action="store_true")

    p_bridge = sub.add_parser(
        "ingest-sql-gate",
        help="Convert a sql-gate-mcp JSONL audit log into eval-gate TraceEvent JSONL.",
    )
    p_bridge.add_argument("audit_jsonl", type=Path)
    p_bridge.add_argument("--out", type=Path, required=True)
    p_bridge.add_argument("--run-id", default=None)

    args = parser.parse_args(argv)
    if args.cmd == "ingest-sql-gate":
        converted = convert_sql_gate_audit_jsonl(args.audit_jsonl, args.out, run_id=args.run_id)
        print(
            json.dumps(
                {
                    "converted_traces": len(converted),
                    "out": str(args.out.resolve()),
                    "run_id": args.run_id or args.audit_jsonl.stem,
                },
                indent=2,
            )
        )
        return 0

    if args.cmd == "history":
        store = TraceStore(args.db)
        run_ids = store.list_run_ids(limit=args.limit)
        summaries: list[RunMetrics] = []
        for rid in run_ids:
            events = store.load_run(rid)
            report = evaluate_gate(events, candidate_run_id=rid)
            summaries.append(report.candidate)
        store.close()
        if args.json:
            print(json.dumps([m.model_dump() for m in summaries], indent=2))
        else:
            print(_format_history_markdown(summaries))
        return 0

    policy = GatePolicy(
        max_p95_latency_ms=args.max_p95_ms,
        max_mean_cost_usd=args.max_cost_usd,
        max_failure_rate=args.max_failure_rate,
    )
    cand_events = load_jsonl_traces(args.candidate, run_id=args.candidate.stem)
    base_events = load_jsonl_traces(args.baseline, run_id=args.baseline.stem) if args.baseline else None

    if args.db is not None:
        store = TraceStore(args.db)
        store.ingest(cand_events)
        if base_events:
            store.ingest(base_events)
        store.close()

    report = evaluate_gate(
        cand_events,
        baseline_events=base_events,
        policy=policy,
        candidate_run_id=args.candidate.stem,
        baseline_run_id=args.baseline.stem if args.baseline else "baseline",
    )
    if args.json:
        print(report.model_dump_json(indent=2))
    else:
        print(format_markdown_report(report))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

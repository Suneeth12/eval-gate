"""CLI entrypoint for eval-gate JSONL ingestion and CI regression gating."""

from __future__ import annotations

import argparse
from pathlib import Path

from eval_gate.gate import evaluate_gate, format_markdown_report
from eval_gate.models import GatePolicy
from eval_gate.store import TraceStore, load_jsonl_traces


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

    args = parser.parse_args(argv)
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

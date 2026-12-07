"""Baseline-vs-candidate regression gate and GitHub Actions Markdown reporter."""

from __future__ import annotations

import math

from eval_gate.detectors import audit_trace
from eval_gate.models import GatePolicy, GateReport, RunMetrics, TraceEvent, TraceFinding


def _percentile_95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
    return round(ordered[idx], 2)


def _compute_run_metrics(
    run_id: str, events: list[TraceEvent], policy: GatePolicy
) -> tuple[RunMetrics, list[TraceFinding]]:
    findings: list[TraceFinding] = []
    failed_ids: set[str] = set()
    for ev in events:
        ev_findings = audit_trace(ev, policy)
        if ev_findings:
            failed_ids.add(ev.trace_id)
            findings.extend(ev_findings)

    total = len(events)
    fail_rate = round(len(failed_ids) / total, 4) if total else 0.0
    p95 = _percentile_95([e.latency_ms for e in events])
    mean_cost = round(sum(e.cost_usd for e in events) / total, 6) if total else 0.0
    metrics = RunMetrics(
        run_id=run_id,
        total_traces=total,
        failed_traces=len(failed_ids),
        failure_rate=fail_rate,
        p95_latency_ms=p95,
        mean_cost_usd=mean_cost,
    )
    return metrics, findings


def evaluate_gate(
    candidate_events: list[TraceEvent],
    *,
    baseline_events: list[TraceEvent] | None = None,
    policy: GatePolicy | None = None,
    candidate_run_id: str = "candidate",
    baseline_run_id: str = "baseline",
) -> GateReport:
    """Compare candidate trace run against policy caps and optional frozen baseline."""
    pol = policy or GatePolicy()
    cand_metrics, findings = _compute_run_metrics(candidate_run_id, candidate_events, pol)
    base_metrics: RunMetrics | None = None
    if baseline_events is not None:
        base_metrics, _ = _compute_run_metrics(baseline_run_id, baseline_events, pol)

    gate_failures: list[str] = []
    if cand_metrics.total_traces == 0:
        gate_failures.append("Candidate run has 0 traces.")
    if cand_metrics.failure_rate > pol.max_failure_rate:
        gate_failures.append(
            f"Trace failure rate {cand_metrics.failure_rate:.1%} exceeds cap {pol.max_failure_rate:.1%} "
            f"({cand_metrics.failed_traces}/{cand_metrics.total_traces} failed)."
        )
    if cand_metrics.p95_latency_ms > pol.max_p95_latency_ms:
        gate_failures.append(
            f"Candidate p95 latency {cand_metrics.p95_latency_ms}ms exceeds cap {pol.max_p95_latency_ms}ms."
        )
    if cand_metrics.mean_cost_usd > pol.max_mean_cost_usd:
        gate_failures.append(
            f"Candidate mean cost ${cand_metrics.mean_cost_usd:.5f} exceeds cap ${pol.max_mean_cost_usd:.5f}."
        )
    if base_metrics is not None and base_metrics.p95_latency_ms > 0:
        delta_pct = ((cand_metrics.p95_latency_ms - base_metrics.p95_latency_ms) / base_metrics.p95_latency_ms) * 100.0
        if delta_pct > pol.max_latency_regression_pct:
            gate_failures.append(
                f"p95 latency regressed +{delta_pct:.1f}% vs baseline "
                f"({base_metrics.p95_latency_ms}ms -> {cand_metrics.p95_latency_ms}ms, "
                f"cap +{pol.max_latency_regression_pct:.1f}%)."
            )

    return GateReport(
        passed=len(gate_failures) == 0,
        candidate=cand_metrics,
        baseline=base_metrics,
        findings=findings,
        gate_failures=gate_failures,
    )


def _format_metrics_row(label: str, metrics: RunMetrics) -> str:
    return (
        f"| {label} (`{metrics.run_id}`) | {metrics.total_traces} | {metrics.failed_traces} | "
        f"{metrics.failure_rate:.1%} | {metrics.p95_latency_ms:.1f}ms | ${metrics.mean_cost_usd:.5f} |"
    )


def format_markdown_report(report: GateReport) -> str:
    status = "PASS" if report.passed else "FAIL"
    lines = [
        f"## eval-gate CI Report: `{status}`",
        "",
        "| Run | Traces | Failed | Failure Rate | p95 Latency | Mean Cost |",
        "| :--- | ---: | ---: | ---: | ---: | ---: |",
        _format_metrics_row("Candidate", report.candidate),
    ]
    if report.baseline is not None:
        lines.append(_format_metrics_row("Baseline", report.baseline))
    if report.gate_failures:
        lines.extend(["", "### Gate Failures", *[f"- {msg}" for msg in report.gate_failures]])
    if report.findings:
        finding_lines = [
            f"- `{f.trace_id}` [`{f.severity}`] `{f.rule_id}`: {f.detail}"
            for f in report.findings[:20]
        ]
        lines.extend(["", "### Trace Findings", *finding_lines])
    return "\n".join(lines) + "\n"

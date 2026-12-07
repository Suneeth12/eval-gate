"""eval-gate: Zero-SaaS CI/CD agent trace regression gateway."""

from eval_gate.detectors import audit_trace
from eval_gate.gate import evaluate_gate
from eval_gate.models import GatePolicy, GateReport, TraceEvent, TraceFinding
from eval_gate.store import TraceStore

__all__ = ["GatePolicy", "GateReport", "TraceEvent", "TraceFinding", "TraceStore", "audit_trace", "evaluate_gate"]

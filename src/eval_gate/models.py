"""Strict Pydantic v2 schemas for agent execution traces and CI regression gates."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ToolCall(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    allowed: bool = True
    error: str | None = None


class TraceEvent(BaseModel):
    """Normalized execution trace emitted by an LLM app, MCP server, or RAG pipeline."""

    model_config = ConfigDict(extra="forbid")

    trace_id: str = Field(min_length=1)
    run_id: str = Field(default="default")
    prompt: str
    response: str
    tool_calls: list[ToolCall] = Field(default_factory=list)
    expected_keys: list[str] = Field(default_factory=list)
    output_json: dict[str, Any] | None = None
    citations: list[str] = Field(default_factory=list)
    require_citation: bool = False
    latency_ms: float = Field(default=0.0, ge=0.0)
    tokens_total: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0.0)


class TraceFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    trace_id: str
    rule_id: str
    severity: Literal["critical", "high", "medium"]
    detail: str


class GatePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    max_tool_loop_repeats: int = Field(default=3, ge=2)
    max_p95_latency_ms: float = Field(default=1_500.0, gt=0.0)
    max_mean_cost_usd: float = Field(default=0.05, ge=0.0)
    max_latency_regression_pct: float = Field(default=25.0, ge=0.0)
    max_failure_rate: float = Field(default=0.0, ge=0.0, le=1.0)


class RunMetrics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    total_traces: int
    failed_traces: int
    failure_rate: float
    p95_latency_ms: float
    mean_cost_usd: float


class GateReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    passed: bool
    candidate: RunMetrics
    baseline: RunMetrics | None = None
    findings: list[TraceFinding] = Field(default_factory=list)
    gate_failures: list[str] = Field(default_factory=list)

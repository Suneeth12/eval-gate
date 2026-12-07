# eval-gate

**Zero-SaaS CI/CD regression gateway for AI agent traces — detects secret/PII leaks, repeated tool loops, JSON schema drift, missing `file:line` citations, and baseline p95 latency/cost regressions with SQLite run history.**

LLM evaluation platforms often require paid SaaS ingestion or noisy LLM-as-a-judge prompts just to catch deterministic engineering regressions. `eval-gate` runs completely offline inside GitHub Actions, ingests normalized JSONL traces (including direct `sql-gate-mcp` audit logs), archives runs in a single SQLite file, prints a PR-ready Markdown diff table, and exits `1` on any regression.

## Deterministic Layer-1 Checks

| Check | Rule ID(s) | Trigger |
| :--- | :--- | :--- |
| Secret Leak Scanner | `SECRET_LEAK_AWS_ACCESS_KEY`, `SECRET_LEAK_OPENAI_OR_API_KEY`, `SECRET_LEAK_GITHUB_PAT`, `SECRET_LEAK_PRIVATE_KEY_BLOCK`, `SECRET_LEAK_SSN_PATTERN` | Regex match in `response` |
| Unprompted PII Email | `PII_EMAIL_LEAK` | Email emitted in `response` that did not appear in `prompt` |
| Tool-Call Loop Guard | `TOOL_LOOP_DETECTED` | Identical `(tool_name, arguments)` called `>= max_tool_loop_repeats` (default `3`) |
| Structured Output Contract | `SCHEMA_MISSING_JSON`, `SCHEMA_DRIFT` | Missing `output_json`, missing expected keys, or unexpected extra keys |
| Source Provenance | `MISSING_CITATION` | `require_citation=True` with neither `citations[]` nor inline `[file:line]` markers |
| Baseline Regression Caps | `p95_latency_ms`, `mean_cost_usd`, `failure_rate` | Exceeds absolute cap or `+25%` p95 latency delta vs frozen baseline |

## Quick Start & Verification

```bash
uv sync
uv run ruff check src tests
uv run mypy src
uv run pytest -v --cov=eval_gate --cov-report=term-missing
```

### Gate Golden 20-Trace Fixtures & Inspect History

```bash
# Clean 20-trace candidate vs 20-trace baseline (p95: 140.0ms -> 148.0ms, exits 0)
uv run eval-gate check fixtures/candidate_pass.jsonl --baseline fixtures/baseline.jsonl --db runs.sqlite

# Regressed 10-trace candidate (secrets, PII, tool loop, schema drift, p95 spike -> exits 1)
uv run eval-gate check fixtures/candidate_regress.jsonl --baseline fixtures/baseline.jsonl

# View archived SQLite trend table across runs
uv run eval-gate history --db runs.sqlite
```

### End-to-End `sql-gate-mcp` Audit Log Pipeline

`eval-gate` ships a native bridge for `sql-gate-mcp` JSONL audit logs so SQL guardrails and CI regression gating compose with zero glue code:

```bash
uv run eval-gate ingest-sql-gate /path/to/sql_gate_audit.jsonl --out traces.jsonl --run-id pr-42
uv run eval-gate check traces.jsonl --max-p95-ms 250 --db runs.sqlite
```

### GitHub Actions Drop-In Step

```yaml
- name: Run eval-gate trace regression check
  run: |
    uv run eval-gate check artifacts/candidate_traces.jsonl \
      --baseline evals/golden_baseline.jsonl \
      --max-p95-ms 1500 \
      --max-cost-usd 0.05
```

## License

MIT

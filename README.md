# eval-gate

**Zero-SaaS CI/CD regression gateway for LLM and MCP agent traces.**

Prompt edits, model swaps, and tool-schema changes silently break production agents in ways standard unit tests miss. `eval-gate` ingests JSONL execution traces into a single-file SQLite archive, enforces deterministic Layer-1 safety & reliability checks, compares candidate runs against a frozen baseline, and exits non-zero in GitHub Actions on any regression.

## Deterministic Detectors

- **Secret & PII Leak Scanner (`detectors.py`):** Blocks leaked AWS keys, API tokens, GitHub PATs, private keys, SSNs, and unprompted email addresses.
- **Tool-Call Loop Detector:** Flags agents stuck repeating identical `(tool_name, arguments)` calls above `max_tool_loop_repeats`.
- **Structured Schema Drift Gate:** Verifies `output_json` matches `expected_keys` exactly (rejecting both missing and unexpected keys).
- **Citation Grounding Check:** Enforces `file:line` provenance on traces with `require_citation=True`.
- **p95 Latency & Mean Cost Regression Budgets (`gate.py`):** Fails CI when candidate p95 latency regresses past `max_latency_regression_pct` vs. baseline or exceeds hard latency/cost caps.

## Quick Start

```bash
uv sync
uv run ruff check src tests
uv run pytest -v
uv run eval-gate check fixtures/candidate_pass.jsonl --baseline fixtures/baseline.jsonl
```

## License

MIT

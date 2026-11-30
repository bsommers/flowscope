---
phase: 05-honest-baseline-probe-gate-ci-ops
plan: 03
status: complete
---

# Plan 05-03 Summary: Re-derivable Synth Summary & Marker-Block Doc Renderer

## Completed
- Created `eval/bench_summary.py`: wraps `flowscope compare --verify-recall`, implements independent Python per-CWE scorer (`extract_locations`, `score_by_cwe`) matching `compare.rs` (±3 line tolerance), aborts with `ScorerDivergence` on any TP/FP/FN mismatch, and builds deterministic `eval/results/bench-summary.json` (no latency/timestamps).
- Created `eval/bench_render.py`: renders `badge-precision`, `precision-inline`, `synth-table`, and `synth-provenance` into allowlisted `README.md` and `docs/BENCHMARK_REPORT.md`, with `--write` / `--check` and dated `bench:historical` region validation.
- Registered `bench-summary` and `bench-render` subcommands in `eval/harness.py`.
- Updated `README.md` and `docs/BENCHMARK_REPORT.md` to use generated blocks and dated historical regions; relabeled SARIF Flow Fidelity badge as synth-corpus and third-party rows as carried over / not re-run.
- Added `eval/tests/test_bench_summary.py` and `eval/tests/test_bench_render.py` (10 tests total, including stale-literal guard).

## Verification
- `python3 eval/harness.py bench-summary --flowscope-bin /datanapps/cargo-target/flowscope/release/flowscope --out eval/results/bench-summary.json` + `--check`: passed (all 4 languages, zero scorer divergence).
- `python3 eval/harness.py bench-render --write` + `--check`: passed (`bench-render: PASS`).
- `python3 -m pytest -q eval/tests/test_bench_summary.py eval/tests/test_bench_render.py`: 10 passed.
- Drift guard (`jq '.pooled.precision = 0.5'`): `bench-render --check` exited 1 as expected.

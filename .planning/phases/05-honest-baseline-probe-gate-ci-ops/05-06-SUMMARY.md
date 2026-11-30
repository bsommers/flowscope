---
phase: 05-honest-baseline-probe-gate-ci-ops
plan: 06
status: complete
---

# Plan 05-06 Summary: Baseline Reproduction Script & Divergence Record

## Completed
- Created `scripts/reproduce_baseline.sh` (executable): builds release binary, runs `probes --check` (or `--update-baseline` under `--regenerate`), clones pinned `bsommers/synth` via `GIT_CONFIG_*` env headers when absent (or validates existing checkout without clobbering), runs `bench-summary --check`, and finishes with `bench-render --check`; supports `--skip-synth` and `--help`.
- Created `.planning/phases/05-honest-baseline-probe-gate-ci-ops/05-BASELINE-DIVERGENCE.md` recording agent-reported vs reproduced probe counts (`25/60` vs `16/60`: Python `5/24`, JS `5/20`, Go `6/16`) and per-language synth rescoring (`eval/results/bench-summary.json`), with evidenced/unconfirmed probable causes and decision to use reproduced figures as the gate baseline.

## Verification
- `bash -n scripts/reproduce_baseline.sh && bash scripts/reproduce_baseline.sh --help`: passed.
- `CARGO_TARGET_DIR=/datanapps/cargo-target/flowscope bash scripts/reproduce_baseline.sh --skip-synth`: passed (`probe gate: PASS`, `bench-render: PASS`, `reproduction OK`).
- `CARGO_TARGET_DIR=/datanapps/cargo-target/flowscope bash scripts/reproduce_baseline.sh`: passed (`probe gate: PASS`, `bench-summary: PASS`, `bench-render: PASS`, `reproduction OK`).
- `05-BASELINE-DIVERGENCE.md` probe count cross-check against `baseline.json`: passed (`divergence_check=OK`).

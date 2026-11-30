---
phase: 05-honest-baseline-probe-gate-ci-ops
plan: 07
status: complete
---

# Plan 05-07 Summary: CI Probe Gate, Docs Honesty & Fork-Safe `bench.yml`

## Completed
- Created `.github/workflows/probe-gate.yml` with two fork-safe `ubuntu-latest` jobs under `permissions: contents: read`, triggers `push` (`master`), `pull_request` (`master`), and `workflow_dispatch` (no path filters, no secrets, no package installs, no write flags):
  - `probe-gate`: runs `cargo test --test probe_gate -- --nocapture` and `python3 eval/harness.py probes --flowscope-bin target/debug/flowscope --check`.
  - `docs-honesty`: runs `python3 eval/harness.py bench-render --check`, `python3 eval/harness.py check-claims`, and `bash scripts/check_planning_sync.sh`.
- Updated `.github/workflows/bench.yml`:
  - Added `workflow_dispatch:` trigger.
  - Added `id: synth` to the clone step and placed an empty-`SYNTH_TOKEN` check strictly before `rm -rf tests/fixtures/synth`, emitting a `::notice::` and `have_synth=false` before exiting `0`; the token-present path keeps pinned checkout, SHA check, and `remote remove origin`, writing `have_synth=true`.
  - Updated `Run Corpus Syntax & Compilation Validation` to require `tests/fixtures/synth/corpus` only when `HAVE_SYNTH == "true"` while always running `bash scripts/audit_compilation.sh` on tracked fixtures.
  - Added `Bench Summary Drift Check (synth rescoring)` (`if: steps.synth.outputs.have_synth == 'true'`) running `python3 eval/harness.py bench-summary --flowscope-bin ./target/release/flowscope --check`, plus a sibling notice step when `have_synth != 'true'`.
  - Preserved `runs-on: [self-hosted, linux, vm]` and the `Run Benchmark Stability Gate (CV <= 0.05)` step untouched.
- Created `eval/tests/test_ci_workflows.py` covering workflow triggers/permissions/prohibitions, job structures, in-process docs-honesty checks, `bench.yml` fork-safe ordering, and an isolated `tmp_path` execution test of the `id: synth` empty-token skip path.
- Updated `docs/CHANGELOG.md` `[Unreleased]` with entries for `.github/workflows/probe-gate.yml`, `scripts/reproduce_baseline.sh`, and the fork-safe `bench.yml` updates.

## Verification
- `python3 -m pytest -v eval/tests/test_ci_workflows.py`: 6 passed, 0 skipped.
- `python3 -m pytest -q eval/tests`: 111 passed.
- `CARGO_TARGET_DIR=/datanapps/cargo-target/flowscope cargo test --test probe_gate -- --nocapture`: 7 passed.
- `python3 eval/harness.py probes --flowscope-bin /datanapps/cargo-target/flowscope/debug/flowscope --check`: passed (`probe gate: PASS`: go 6/16, javascript 5/20, python 5/24).
- Negative probe baseline check (`FLOWSCOPE_PROBE_BASELINE` with `python.detected` incremented to 6): failed as expected (`probe gate regression: python detected 5/24 < baseline 6`).
- `python3 eval/harness.py bench-render --check`, `python3 eval/harness.py check-claims`, `bash scripts/check_planning_sync.sh`: all exited 0 (`0 violations`, sync passed).
- Negative `bench-render --check` drift test (temporary edit to `README.md`, then restored): exited 1 on drift and exited 0 after restore.
- YAML parsing of `.github/workflows/bench.yml` and `.github/workflows/probe-gate.yml` passed; `tests/fixtures/synth/corpus` verified intact.

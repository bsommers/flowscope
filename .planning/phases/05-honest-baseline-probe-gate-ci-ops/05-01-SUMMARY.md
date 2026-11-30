---
phase: 05-honest-baseline-probe-gate-ci-ops
plan: 01
status: complete
---

# Plan 05-01 Summary: Probe Gate Tracer

## Completed
- Created `tests/fixtures/probes/python/p01_control_concat.py` and `tests/fixtures/probes/baseline.json` (`python`: 1/1 detected).
- Added `tests/contract/probe_gate.rs` (registered in `Cargo.toml`) implementing the D-05 detection rule and D-06 zero-tolerance ratchet with `FLOWSCOPE_PROBE_BASELINE` override support.
- Added `eval/probes.py` (stdlib-only) and registered `probes` subcommand in `eval/harness.py`.
- Added `eval/tests/test_probes.py` (9 tests) and `tests/fixtures/probes/README.md`.

## Verification
- `CARGO_TARGET_DIR=/datanapps/cargo-target/flowscope cargo test --test probe_gate`: 6 passed, 0 failed.
- Raised-baseline negative control (`FLOWSCOPE_PROBE_BASELINE`): failed as expected (`probe gate regression: python detected 1/1 < baseline 2`).
- `FLOWSCOPE_BIN=/datanapps/cargo-target/flowscope/release/flowscope python3 -m pytest -q eval/tests/test_probes.py`: 9 passed.
- `python3 eval/harness.py probes --flowscope-bin /datanapps/cargo-target/flowscope/release/flowscope --check`: `probe gate: PASS`.

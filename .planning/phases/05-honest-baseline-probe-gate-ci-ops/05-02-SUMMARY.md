---
phase: 05-honest-baseline-probe-gate-ci-ops
plan: 02
status: complete
---

# Plan 05-02 Summary: Full 60-Probe Suite & Frozen Baseline

## Completed
- Authored all 60 single-construct CWE-078 taint-fidelity probes under `tests/fixtures/probes/`:
  - `python/` (24): `p01_control_concat.py` through `p24_match_sink_in_case.py`
  - `javascript/` (20): `p01_control_concat.js` through `p20_switch_on_source.js`
  - `go/` (16): `p01_control_concat.go` through `p16_compound_tainted_lhs.go`
- Froze reproduced detection counts in `tests/fixtures/probes/baseline.json` via `eval/harness.py probes --update-baseline`:
  - `python`: **5 / 24** (`p01_control_concat.py`, `p02_control_fstring.py`, `p03_control_format.py`, `p12_augassign_tainted_lhs.py`, `p19_lambda_param.py`)
  - `javascript`: **5 / 20** (`p01_control_concat.js`, `p02_control_template.js`, `p06_await_assign.js`, `p07_await_source.js`, `p08_await_helper.js`)
  - `go`: **6 / 16** (`p01_control_concat.go`, `p02_control_sprintf.go`, `p08_funclit_immediate.go`, `p13_range_query_values.go`, `p14_compound_append_str.go`, `p15_compound_two_step.go`)
  - Total: **16 / 60**
- Added `probe_layout_matches_documented_counts` to `tests/contract/probe_gate.rs` pinning on-disk counts at 24/20/16.
- Updated `tests/fixtures/probes/README.md` with the dated snapshot counts and full 60-probe construct table.

## Verification
- `bash scripts/audit_compilation.sh tests/fixtures/probes`: 60/60 passed (Python 24/24, JS 20/20, Go 16/16).
- `CARGO_TARGET_DIR=/datanapps/cargo-target/flowscope cargo test --test probe_gate`: 7 passed, 0 failed.
- `python3 eval/harness.py probes --flowscope-bin /datanapps/cargo-target/flowscope/release/flowscope --check`: `probe gate: PASS`.
- Layout negative control: temporarily moving `p16_compound_tainted_lhs.go` failed `probe_layout_matches_documented_counts` (`found 15`, expected `16`), then passed after restore.
- `git status --short src/ rules/ tests/fixtures/synth/`: clean (0 changes).

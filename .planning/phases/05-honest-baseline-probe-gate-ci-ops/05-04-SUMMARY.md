---
phase: 05-honest-baseline-probe-gate-ci-ops
plan: 04
status: complete
---

# Plan 05-04 Summary: Synthetic Smoke Labeling & Claims Guard

## Completed
- Created `eval/claims.py` (stdlib-only) and registered `check-claims` subcommand in `eval/harness.py`.
- Added `eval/tests/test_claims.py` covering all claim spellings, 2-before/3-after qualifier window, `claims-guard: allow`, and CLI exit codes.
- Created `eval/data/SYNTHETIC_SMOKE_DATA.json` and `eval/data/README.md` labeling `sample_diversevul.jsonl` and `sample_primevul.jsonl` (720 records each) as synthetic smoke data without altering the JSONL files.
- Updated `eval/README.md` and `scripts/run_benchmark.sh` to label bundled samples as synthetic smoke data and document `probes`, `bench-summary`, `bench-render`, and `check-claims`.
- Added `eval/tests/test_synthetic_marker.py`.

## Verification
- `python3 -m pytest -q eval/tests/test_synthetic_marker.py eval/tests/test_power.py eval/tests/test_claims.py`: 31 passed.
- `git diff HEAD --exit-code eval/data/sample_primevul.jsonl eval/data/sample_diversevul.jsonl`: clean (byte-identical).
- `python3 eval/harness.py check-claims --root .`: exited 1 with 17 violations (none in `eval/README.md`, `eval/data/README.md`, or `scripts/run_benchmark.sh`; remaining 17 are in `.planning/CHECKPOINT.md`, `README.md`, and `docs/*.md` for Plan 05-05).

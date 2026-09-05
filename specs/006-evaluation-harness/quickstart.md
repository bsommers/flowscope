# Quickstart: Held-Out Evaluation Harness

**Feature**: `specs/006-evaluation-harness/spec.md`

A validation guide, not an implementation guide — proves the harness works end-to-end once built.
See `contracts/` for exact interfaces and `data-model.md` for entity shapes.

## Prerequisites

- A Rust release build of flowscope: `cargo build --release` (repository root).
- Python 3 (ADR 0004) — no new third-party dependency beyond the standard library
  (research.md #1).
- A local, pre-obtained copy of the primary held-out dataset (CVEfixes preferred) — a one-time
  manual download, never fetched by the harness itself (research.md #2). A small held-out *slice*
  (a handful of qualifying CVE fixes covering a few of flowscope's 9 CWE classes) is enough to run
  every check below; the full dataset is not required for validation.
- A `--dataset-version` label for whatever slice you obtained (e.g. the CVEfixes release you
  downloaded).

## Validate: User Story 1 — accuracy metrics on held-out code (P1)

```bash
python3 eval/harness.py run \
  --flowscope-bin target/release/flowscope \
  --dataset /path/to/cvefixes-slice.db \
  --dataset-format cvefixes \
  --dataset-version "cvefixes-2026-slice-1" \
  --out /tmp/report.json
```

**Expected outcome**: the command exits `0` and `/tmp/report.json` (`contracts/
evaluation-report-schema.md`) contains non-null `metrics.overall.precision`, `.recall`, and `.f1`,
each computed from `sample_outcome_counts`. Re-running the identical command produces a
byte-identical `metrics` object (spec Acceptance Scenario 1.4).

## Validate: User Story 2 — safe-code false-positive rate is its own number (P2)

```bash
python3 -c "
import json
r = json.load(open('/tmp/report.json'))
assert 'safe_code_false_positive_rate' in r['metrics']['overall']
assert r['metrics']['overall']['safe_code_false_positive_rate'] != r['metrics']['overall']['precision']
print('ok:', r['metrics']['overall']['safe_code_false_positive_rate'])
"
```

**Expected outcome**: `safe_code_false_positive_rate` is present and reported as a distinct field
from `precision` (they are different quantities and will typically differ numerically) — confirms
FR-003/SC-002.

## Validate: User Story 3 — scaling measurement and regression flagging (P2)

```bash
# First run establishes a baseline.
python3 eval/harness.py run --flowscope-bin target/release/flowscope \
  --dataset /path/to/cvefixes-slice.db --dataset-format cvefixes \
  --dataset-version "cvefixes-2026-slice-1" --out eval/results/baseline.json

# Second run, deliberately compared against an artificially fast/low-memory synthetic baseline
# to prove the flag actually fires (a real regression test, not just a happy-path check).
python3 -c "
import json
b = json.load(open('eval/results/baseline.json'))
for s in b['scaling']:
    s['wall_clock_seconds'] = 0.0001
    s['peak_memory_bytes'] = 1
json.dump(b, open('/tmp/artificially-fast-baseline.json', 'w'))
"
python3 eval/harness.py run --flowscope-bin target/release/flowscope \
  --dataset /path/to/cvefixes-slice.db --dataset-format cvefixes \
  --dataset-version "cvefixes-2026-slice-1" \
  --baseline /tmp/artificially-fast-baseline.json --out /tmp/regressed-report.json
```

```bash
jq '.scaling[] | select(.regression != null)' /tmp/regressed-report.json
```

**Expected outcome**: at least one `scaling[]` entry has a non-null `regression` object, confirming
FR-005/SC-003 — the harness distinctly surfaces a scaling regression rather than requiring manual
comparison of raw numbers.

## Validate: User Story 4 — same harness works across two builds without modification (P3)

```bash
# Build A: current HEAD.
cargo build --release
cp target/release/flowscope /tmp/flowscope-build-a

# Build B: any other commit (e.g. checkout an earlier phase, rebuild).
git stash && git checkout <earlier-phase-commit> && cargo build --release
cp target/release/flowscope /tmp/flowscope-build-b
git checkout - && git stash pop

python3 eval/harness.py run --flowscope-bin /tmp/flowscope-build-a \
  --dataset /path/to/cvefixes-slice.db --dataset-format cvefixes \
  --dataset-version "cvefixes-2026-slice-1" --out /tmp/report-a.json
python3 eval/harness.py run --flowscope-bin /tmp/flowscope-build-b \
  --dataset /path/to/cvefixes-slice.db --dataset-format cvefixes \
  --dataset-version "cvefixes-2026-slice-1" --out /tmp/report-b.json
```

```bash
python3 -c "
import json
a = json.load(open('/tmp/report-a.json'))
b = json.load(open('/tmp/report-b.json'))
assert set(a.keys()) == set(b.keys())
assert set(a['metrics'].keys()) == set(b['metrics'].keys())
print('same shape: ok')
"
```

**Expected outcome**: no harness code change was needed between the two runs, and both reports
share the same top-level shape (SC-004) — directly comparable per FR-010.

## Validate edge cases

- **Uncovered CWE**: include one dataset sample labeled with a CWE that has no
  `rules/python/cwe-*.yaml` file; confirm it appears in `sample_outcome_counts.cwe_not_covered`,
  not folded into `false_negative` (FR-009).
- **Unparseable sample**: hand-craft one sample file with invalid Python syntax; confirm it appears
  in `sample_outcome_counts.parse_coverage_gap`, excluded from the precision/recall denominators
  (Edge Cases).
- **Dataset version mismatch**: attempt to pass two reports with different `dataset.version`
  values to any comparison step; confirm the mismatch is visible, never silently treated as
  comparable (FR-008, Edge Cases).

## Validate: anti-overfitting structural guard (FR-011)

`eval/coverage.py` legitimately *reads* `rules/python/cwe-*.yaml` (research.md #6), so the check
must confirm no *write* to that path exists, not merely that the path is never mentioned:

```bash
grep -rnE "open\([^)]*rules/python[^)]*['\"](w|a|x)" eval/ \
  && echo "FAIL: eval/ writes to rules/python/" \
  || echo "confirmed: no eval/ code path writes to rules/python/"
```

**Expected outcome**: no match — every `rules/python` reference under `eval/` (e.g.
`eval/coverage.py`'s enumeration) is a read, never a write, confirming research.md #10's structural
(not just documented) enforcement of FR-011.

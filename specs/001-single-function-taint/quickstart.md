# Quickstart: Single-Function Taint Detection

**Feature**: `specs/001-single-function-taint/spec.md`

This is a validation guide, not an implementation guide — it proves the feature works end-to-end
once built. See `contracts/` for the exact CLI/output contracts and `data-model.md` for entity
shapes referenced below.

## Prerequisites

- A Rust stable toolchain installed (ADR 0002).
- A local clone of `bsommers/synth`, pinned to a known commit, for the Phase-0-equivalent smoke
  test (research.md §8). It is used read-only and is never vendored into this repository
  (Technology & Tooling Constraints).

```bash
git clone https://github.com/bsommers/synth /path/to/synth
cd /path/to/synth && git checkout <pinned-commit>
```

## Build

```bash
cargo build --release
```

## Validate: User Story 1 — real flow flagged, sanitized flow is not (P1)

Using synth's own paired vulnerable/negative Python samples for one in-scope CWE (research.md §2),
e.g. CWE-078:

```bash
./target/release/taintscope scan /path/to/synth/corpus/python/cwe-078-os-command-injection/vuln_variant_1.py
./target/release/taintscope scan /path/to/synth/corpus/python/cwe-078-os-command-injection/negative_1.py
```

**Expected outcome**: the first command's SARIF output (`contracts/cli-interface.md`) contains one
`result` with `ruleId: "CWE-078"`; the second command's output contains zero `results` for that
file. This is spec Acceptance Scenarios 1 and 2 under User Story 1.

## Validate: User Story 2 — remap-free SARIF (P2)

```bash
./target/release/taintscope scan /path/to/synth/corpus/python/cwe-078-os-command-injection/vuln_variant_1.py | jq '.runs[0].results[0].ruleId'
```

**Expected outcome**: `"CWE-078"` — a CWE identifier directly, with no separate lookup table
needed to interpret it (spec Acceptance Scenario 2 under User Story 2). Validate the output
against the SARIF v2.1.0 JSON schema as part of this check (Principle VI).

## Validate: User Story 3 — full code flow path (P3)

```bash
./target/release/taintscope scan /path/to/synth/corpus/python/cwe-078-os-command-injection/vuln_variant_1.py \
  | jq '.runs[0].results[0].codeFlows[0].threadFlows[0].locations | length'
```

**Expected outcome**: a value ≥ 2 (source and sink at minimum; more if the sample has an
intermediate propagating assignment) — never just the sink's location alone.

## Validate: determinism (FR-007, SC-003)

```bash
./target/release/taintscope scan /path/to/synth/corpus/python | sha256sum
./target/release/taintscope scan /path/to/synth/corpus/python | sha256sum
```

**Expected outcome**: identical hashes across both runs.

## Validate: partial-failure isolation (FR-008, SC-005)

```bash
echo "def f(: syntax error" > /tmp/bad.py
./target/release/taintscope scan /tmp/bad.py /path/to/synth/corpus/python/cwe-078-os-command-injection/vuln_variant_1.py
echo "exit code: $?"
```

**Expected outcome**: exit code `0`; the well-formed file's finding is still present in the SARIF
output; `/tmp/bad.py`'s failure appears under `toolExecutionNotifications`, not as a fatal error.

## Validate: Phase 0 sanity floor (research.md §8)

```bash
./target/release/taintscope scan /path/to/synth/corpus/python > taintscope-results.sarif
python3 /path/to/synth/tools/evaluate_scanner.py --results taintscope-results.sarif
```

**Expected outcome**: recall on the 9 in-scope CWEs meets or exceeds the published Semgrep/Bandit/
gosec baseline (3-19%, per synth's `docs/SCANNER_COMPARISON.md`) — this is the sanity floor, not
the feature's real evaluation bar (SC-002 defers that to a dedicated evaluation-methodology
feature against a held-out set, per constitution Principle IV).

## Validate: `--version` (research.md §7)

```bash
./target/release/taintscope --version
```

**Expected outcome**: a single semver string (e.g., `taintscope 0.1.0`).

# Quickstart: Intra-File Interprocedural Taint via Function Summaries

**Feature**: `specs/004-intrafile-function-summaries/spec.md`

This is a validation guide, not an implementation guide — it proves the feature works end-to-end
once built. See `contracts/` for the exact output-format additions, `data-model.md` for entity
shapes, and Phase 1's own `specs/001-single-function-taint/quickstart.md` for the baseline
single-function checks this feature must not regress.

## Prerequisites

Same as Phase 1: a Rust stable toolchain (ADR 0002) and a local, pinned-commit clone of
`bsommers/synth` (read-only, never vendored — Technology & Tooling Constraints).

## Build

```bash
cargo build --release
```

## Validate: User Story 1 — cross-function detection, single hop (P1)

Every in-scope CWE's `vuln_variant_2.py` synth fixture is already a same-file, single-hop
caller/helper pair (e.g. `tests/fixtures/synth/corpus/python/cwe-078-os-command-injection/vuln_variant_2.py`:
`ping_host(host)` calls `_build_ping_command(host)`, which builds and returns the tainted string
`os.system` then uses):

```bash
./target/release/flowscope scan tests/fixtures/synth/corpus/python/cwe-078-os-command-injection/vuln_variant_2.py \
  | jq '.runs[0].results[] | select(.message.text | contains("in function '"'"'ping_host'"'"'"))'
```

**Expected outcome**: a `CWE-078` finding whose `codeFlows` path starts at `ping_host`'s parameter
`host`, crosses into the call to `_build_ping_command`, and ends at that function's own
string-building return — not merely a finding attributed to `_build_ping_command`'s own parameter
in isolation (spec Acceptance Scenario 1; see `tests/integration/us1_cross_function_vuln_variant_2.rs`).

## Validate: User Story 1 — multi-hop chain (Acceptance Scenario 4 / clarification)

`tests/fixtures/interprocedural/multi_hop_chain.py`: `entry(host)` → `forward(x)` → `run_sink(target)`.

```bash
./target/release/flowscope scan tests/fixtures/interprocedural/multi_hop_chain.py
```

**Expected outcome**: a `CWE-078` finding (attributed to `entry`) whose path spans all three
functions in call order — confirms transitive (not just one-hop) summary composition
(`/speckit-clarify` decision B; see `tests/integration/us1_cross_function_multi_hop.rs`).

## Validate: User Story 2 — helper-internal sanitization suppresses the cross-function finding (P2)

`tests/fixtures/interprocedural/helper_sanitizes_before_sink.py`: `entry(host)` calls
`run_ping_safe(target)`, which applies `shlex.quote` (an existing CWE-078 sanitizer rule,
`rules/python/cwe-078.yaml`) before its own `os.system` call.

```bash
./target/release/flowscope scan tests/fixtures/interprocedural/helper_sanitizes_before_sink.py \
  | jq '.runs[0].results'
```

**Expected outcome**: no `CWE-078` finding at all — `run_ping_safe` sanitizes before its own sink
(no standalone finding either), and `entry`'s call is composed precisely, not conservatively.
Confirms `FunctionSummary` composition correctly propagates sanitization across the call
boundary, fixing the false positive Phase 1's conservative default alone would produce
(research.md #1; see `tests/integration/us2_helper_sanitizes_before_sink.rs`).

## Validate: User Story 3 — full cross-function path inspection (P3)

```bash
./target/release/flowscope scan tests/fixtures/interprocedural/multi_hop_chain.py \
  | jq '.runs[0].results[0].codeFlows[0].threadFlows[0].locations'
```

**Expected outcome**: at least three ordered location entries (source in `entry`, each crossing
call, the sink in `run_sink`), each distinguishable by function via its message text — never
collapsed into a single opaque "call is tainted" step (see
`tests/integration/us3_cross_function_code_flow_order.rs`).

## Validate: recursion doesn't hang or crash (FR-005)

`tests/fixtures/interprocedural/mutual_recursion.py`: `a` and `b` call each other, decrementing a
depth counter until `a` reaches its base case and calls `os.system(x)`.

```bash
timeout 10 ./target/release/flowscope scan tests/fixtures/interprocedural/mutual_recursion.py; echo "exit: $?"
```

**Expected outcome**: completes well within the timeout (exit code `0` or `1`, never `124`
timeout) and produces a `CWE-078` finding for the reachable `os.system(x)` call — confirms the
SCC/fixed-point algorithm (research.md #3) terminates on a mutually-recursive same-file pair.

## Validate: incremental re-scan reuses the cache (FR-010, SC-004)

```bash
rm -rf .flowscope
./target/release/flowscope scan tests/fixtures/interprocedural/multi_hop_chain.py > /dev/null
cat .flowscope/summary-cache.json | python3 -m json.tool | head -5   # created after the first scan

# Second scan, no source changes:
FLOWSCOPE_DEBUG_CACHE=1 ./target/release/flowscope scan tests/fixtures/interprocedural/multi_hop_chain.py > /dev/null
```

**Expected outcome**: `.flowscope/summary-cache.json` (`contracts/summary-cache-schema.md`) exists
after the first scan; the second scan's stderr includes a line ending in `0 computed fresh`,
confirming every function's summary was served from cache rather than recomputed, since no source
changed between the two runs (see `tests/integration/cache_reuse.rs` for the automated version of
this exact check).

## Validate: coverage-gap notification is explicit, never silent (FR-006, SC-005)

The real, shipped work budget (`engine::summary::DEFAULT_WORK_BUDGET`) is deliberately generous —
sized well above any real or held-out sample (research.md #3) — so it's not expected to trigger on
any normal fixture. `FLOWSCOPE_TEST_WORK_BUDGET` (a test-only escape hatch, `src/cli/mod.rs`)
overrides it to reliably exercise the coverage-gap path without needing a pathologically large
fixture:

```bash
FLOWSCOPE_TEST_WORK_BUDGET=0 ./target/release/flowscope scan tests/fixtures/interprocedural/coverage_gap_budget.py \
  | jq '.runs[0].invocations[0].toolExecutionNotifications[] | select(.descriptor.id == "flowscope/coverage-gap")'
```

**Expected outcome**: a non-empty result matching `contracts/coverage-gap-output.md`'s shape —
never an empty `toolExecutionNotifications` array with the affected function's cross-function
facts just silently missing from output (see `tests/contract/coverage_gap_shape.rs` for the
automated version of this exact check).

## Validate: Phase 1 regression check (FR-008)

Re-run Phase 1's own quickstart (`specs/001-single-function-taint/quickstart.md`) unmodified
against the same `bsommers/synth` corpus and confirm identical results to those already recorded
there — this feature must not change any single-function-only finding's shape, path, or presence.

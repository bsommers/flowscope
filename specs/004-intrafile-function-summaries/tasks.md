---

description: "Task list for Intra-File Interprocedural Taint via Function Summaries"
---

# Tasks: Intra-File Interprocedural Taint via Function Summaries

**Input**: Design documents from `/specs/004-intrafile-function-summaries/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/, quickstart.md — all present.

**Tests**: Included. This project's constitution (Development Workflow & Quality Gates) and Phase
1's own precedent (`specs/001-single-function-taint/tasks.md`) both treat test coverage as
required, not optional, for detection-logic and contract changes.

**Organization**: Tasks are grouped by user story (spec.md) to enable independent implementation
and testing of each story. Foundational tasks (Phase 2) implement the compositional summary engine
itself — the one mechanism all three user stories share (research.md #1: real detection,
precision, and explainability all fall out of the same summary-composition algorithm, not three
separate mechanisms) — so story phases are thinner than Phase 1's, focused on wiring, tests, and
verification specific to each story's acceptance criteria.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependency on an incomplete task)
- **[Story]**: Which user story this task belongs to (US1, US2, US3)
- Every new `tests/{contract,integration}/*.rs` file needs a matching `[[test]]` entry added to
  `Cargo.toml` (see existing entries for the pattern) — bundle that edit into the same task as
  writing the test file; it is not called out as a separate task.
- Fixture `.py` files referenced below that don't already exist are authored as part of the task
  that first uses them, under `tests/fixtures/interprocedural/` (a new directory, parallel to the
  existing `tests/fixtures/edge_cases/` and `tests/fixtures/synth/`).

## Path Conventions

Single Rust project — `src/`, `tests/` at repository root (unchanged from Phase 1;
`plan.md`'s Project Structure).

---

## Phase 1: Setup

**Purpose**: New dependency and module scaffolding.

- [X] T001 Add a version-stable, non-cryptographic content-hash crate (e.g. `twox-hash`, exact
      crate/version per research.md #6) to `Cargo.toml`'s `[dependencies]`.
- [X] T002 [P] Create `src/engine/summary.rs` and `src/engine/cache.rs` (empty modules with a
      module-level doc comment stating their purpose per `plan.md`'s Project Structure), and
      register both via `pub mod summary;` / `pub mod cache;` in `src/engine/mod.rs`.

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: The compositional summary engine and its supporting data model — required by every
user story below. No story-specific finding emission happens yet; this phase makes the mechanism
correct and unit-testable in isolation first.

**⚠️ CRITICAL**: No user story work can begin until this phase is complete.

- [X] T003 Add a `function: String` field to `CodeFlowStep` in `src/engine/model.rs`
      (`data-model.md`); update `emit_finding` in `src/engine/propagate.rs` to populate it with
      `ctx.func_name` for every step it constructs, so every existing Phase 1 finding continues to
      build (with all steps sharing one function name, since Phase 1 findings are single-function).
- [X] T004 Add a `CoverageGapFinding` struct and a `coverage_gaps: Vec<CoverageGapFinding>` field
      on `ScanRun` in `src/engine/model.rs` (`data-model.md`).
- [X] T005 Generalize taint tracking in `src/engine/propagate.rs` from
      `HashMap<String, NodeIndex>` to a per-parameter provenance map (a small `TaintValue`
      carrying the DFG `NodeIndex` used for path reconstruction, plus the set of contributing
      parameter names), updating `walk_block`, `walk_if`, `eval_taint`, and `union_tainted`
      accordingly (research.md #4). Existing Phase 1 tests (`tests/integration/cwe_*.rs`,
      `tests/integration/us1_edge_cases.rs`, etc.) MUST still pass unchanged after this refactor
      (FR-008) — run `cargo test` before moving on.
- [X] T006 [P] In `src/engine/summary.rs`, build a same-file function-name index and a
      `petgraph::Graph` call graph (nodes = function names, edges = a same-file call resolved by
      name) from a `SourceFile` (research.md #3).
- [X] T007 In `src/engine/summary.rs`, compute strongly connected components and a bottom-up
      (reverse topological) processing order over the call graph from T006 via
      `petgraph::algo::tarjan_scc` (research.md #3, FR-005; depends on T006). Implementation note:
      the actual fixed-point driver (T009) doesn't depend on trusting `tarjan_scc`'s traversal
      order for correctness — it runs global rounds over every function (bounded by
      `function_count + 1`, the same provable-convergence argument at a coarser granularity) until
      nothing changes, which is correct regardless of component order; `sccs()` is still exposed
      and unit-tested (see T032) for its own sake (FR-005's recursion story) and as a documented,
      simpler-to-verify substitute for depending on a specific library traversal order.
- [X] T008 [P] Define `FunctionSummary` and `CallSite` structs in `src/engine/model.rs`
      (per-function, per-CWE, per-parameter `param_reaches_sink` / `param_reaches_return`, plus
      `sink_path_template` / `return_path_template`, plus `cache_key` — `data-model.md`).
- [X] T009 In `src/engine/summary.rs`, implement fixed-point per-(function, CWE) summary
      computation: for each SCC in T007's bottom-up order, walk each member function's body once
      per iteration (reusing T005's provenance tracking and Phase 1's existing sink/sanitizer rule
      matching in `src/engine/propagate.rs`), consulting already-computed callee
      `FunctionSummary`s at same-file call sites, iterating within the SCC until no fact changes
      — bounded by `|SCC|+1` iterations, a provable bound (research.md #3; depends on T005, T007,
      T008). Implemented as global rounds over all functions per CWE (see T007 note) rather than
      per-SCC iteration; same provable bound, coarser granularity.
- [X] T010 In `src/engine/summary.rs`, capture the path template (caller path spliced with the
      callee's path, with the call site as the "crossing" step) alongside T009's boolean facts,
      reusing `Dfg::path_to` (`src/ir/dfg.rs`) unchanged (research.md #5; depends on T009).
      Implemented via `Dfg`'s new `spliced` field/`record_with_splice` (`src/ir/dfg.rs`) — a
      crossing node carries the callee's materialized template, so `path_to` produces one
      continuous cross-function path with no special-casing in callers.
- [X] T011 In `src/engine/summary.rs`'s SCC/fixed-point driver, implement the defensive
      work-budget safety valve: track total summary-computation work per file, and when a
      function's summary cannot complete within the bound, record a `CoverageGapFinding` for it
      instead of guessing (FR-006; depends on T009).
- [X] T012 [P] In `src/engine/cache.rs`, implement content-hash cache-key computation: hash a
      function's own source span plus the already-computed `cache_key`s of every same-file
      function it calls, using T001's hash crate (research.md #6). Implementation note: this IR
      has no raw per-function source-text span, so the key hashes the function's parsed
      (`Debug`-formatted) AST shape instead — a sound, if slightly coarser, proxy (documented in
      `cache.rs`'s doc comment).
- [X] T013 [P] In `src/engine/cache.rs`, implement summary cache load/save as a single JSON file
      (`.flowscope/summary-cache.json` by default, `FLOWSCOPE_CACHE_DIR` override), treating a
      missing file, a `cache_version` mismatch, or invalid JSON identically as a full cache miss
      (`contracts/summary-cache-schema.md`).
- [X] T014 In `src/engine/summary.rs`, wire cache lookup/store into the summary computation
      driver: a cache hit for a function's current key skips recomputation (T009-T011); a miss
      computes it, then stores it; the cache file is rewritten in full at scan end, containing
      only entries relevant to the current scan's same-file function set (depends on T009, T012,
      T013).

**Checkpoint**: the summary engine is correct and unit-testable in isolation (see Phase 6's T032/
T033 for its dedicated unit tests). Nothing in the CLI or finding-emission path consumes it yet —
user story implementation can now begin.

---

## Phase 3: User Story 1 - Flag taint that only becomes dangerous after passing through a helper function (Priority: P1) 🎯 MVP

**Goal**: A same-file source/sink pair separated by one or more helper function calls, of any
depth, produces a finding with an accurate, real (not opaque) cross-function path.

**Independent Test**: Run the scanner against a same-file pair (or chain) of functions where an
entry function forwards untrusted data into a helper that performs a dangerous operation (or
returns tainted data unmodified), and confirm a finding is reported identifying the true flow.

### Tests for User Story 1

- [X] T015 [P] [US1] Integration test: every in-scope CWE's `vuln_variant_2.py` synth fixture
      (already present at `tests/fixtures/synth/corpus/python/<cwe-dir>/vuln_variant_2.py` for
      all 9 in-scope CWEs — each one already a same-file caller/helper pair) produces a finding
      whose `codeFlows` path includes a step attributed to each function involved, not one opaque
      call-site step, in `tests/integration/us1_cross_function_vuln_variant_2.rs`. Discovery
      during implementation: CWE-079's sink pattern *is* the function's return value, so its
      "sink" and "return" facts are the same thing — composing it as a call-site sink hit the way
      the other 8 CWEs' action-sinks compose would wrongly manufacture a finding at every caller
      of a function whose return is CWE-079-tainted, so `check_sinks_in_expr`'s composition
      branch explicitly skips return-value-shaped CWEs (guarded by `sink_is_return_value`,
      `src/engine/propagate.rs`); CWE-079 is excluded from this test's per-CWE loop and covered
      by its own dedicated test in the same file instead.
- [X] T016 [P] [US1] Integration test: a new 3-function same-file chain fixture
      `tests/fixtures/interprocedural/multi_hop_chain.py` (`entry(host)` → `forward(x)` →
      `run_sink(target)`, mirroring `quickstart.md`'s multi-hop sample) produces one `CWE-078`
      finding whose path spans all three functions in call order, in
      `tests/integration/us1_cross_function_multi_hop.rs`.
- [X] T017 [P] [US1] Integration test: a new fixture
      `tests/fixtures/interprocedural/no_taint_passed.py` (an entry function that calls a helper
      with only a literal/non-tainted argument, the helper using that argument at a sink) produces
      no cross-function finding for that call, in
      `tests/integration/us1_cross_function_no_taint.rs` (spec Acceptance Scenario 3).

### Implementation for User Story 1

- [X] T018 [US1] In `src/engine/propagate.rs`'s call/sink evaluation, when a call target resolves
      by name to a same-file function, replace the conservative taint-preserving default with a
      lookup into that function's `FunctionSummary` (T009) composed with the call's actual
      argument taint (T005's provenance) — a `CallSite` fact (`data-model.md`) instead of a blind
      assumption (research.md #1-2; depends on T009, T014).
- [X] T019 [US1] Emit a cross-function `Finding` when a T018 `CallSite` composition finds a real
      flow, with `code_flow` spliced from the caller's path up to the call plus the callee's
      stored path template (T010), each step's `function` field (T003) set correctly (depends on
      T018, T010).
- [X] T020 [US1] Wire summary computation into the CLI scan flow in `src/cli/mod.rs`: build the
      call graph and compute/load all of a file's function summaries (T006-T014) before running
      each function's own analysis, so T018/T019's composition has summaries available (depends
      on T019).
- [X] T021 [US1] Extend `finding_to_result` in `src/sarif/serialize.rs` to include each
      `CodeFlowStep.function` in its `ThreadFlowLocation.message.text` (e.g.
      `"{message} (in function '{function}')"`, matching the existing top-level result message
      convention on line 99), so cross-function steps are distinguishable in SARIF output without
      a new SARIF field (depends on T003, T019).

**Checkpoint**: cross-function findings work end-to-end for single- and multi-hop chains. User
Story 1's three acceptance scenarios (plus the clarified multi-hop scenario) all pass
independently of US2/US3.

---

## Phase 4: User Story 2 - Don't flag flows a helper function already neutralizes (Priority: P2)

**Goal**: A same-file helper that fully sanitizes untrusted data it receives does not cause a
cross-function false positive — including when sanitization is on only one of several parameters,
or two or more calls deep in a chain.

**Independent Test**: Run the scanner against a same-file pair of functions where a helper fully
sanitizes the untrusted data it receives before returning it or using it, and confirm no
cross-function finding is reported for the caller's use of that helper.

### Tests for User Story 2

- [X] T022 [P] [US2] Integration test: a new fixture
      `tests/fixtures/interprocedural/helper_sanitizes_before_sink.py` (a helper that applies a
      CWE-078 sanitizer, e.g. `shlex.quote`, to its parameter before calling `os.system`) produces
      no cross-function finding, in `tests/integration/us2_helper_sanitizes_before_sink.rs`.
- [X] T023 [P] [US2] Integration test: a new fixture
      `tests/fixtures/interprocedural/helper_sanitizes_before_return.py` (a helper that sanitizes
      its parameter before returning it; the caller uses only that sanitized return value at a
      sink) produces no cross-function finding, in
      `tests/integration/us2_helper_sanitizes_before_return.rs`.
- [X] T024 [P] [US2] Integration test: a new fixture
      `tests/fixtures/interprocedural/partial_parameter_sanitization.py` (a two-parameter helper
      that sanitizes only one parameter before using both at a sink) still produces a finding for
      the caller's untrusted data reaching the unsanitized parameter, in
      `tests/integration/us2_partial_parameter_sanitization.rs` (spec User Story 2 Acceptance
      Scenario 3).
- [X] T025 [P] [US2] Integration test: a new fixture
      `tests/fixtures/interprocedural/multi_hop_sanitization.py` (`entry` → `forward` →
      `sanitizing_sink`, where sanitization happens in the innermost function, two calls deep)
      produces no finding, in `tests/integration/us2_multi_hop_sanitization.rs`.

### Implementation for User Story 2

- [X] T026 [US2] Fix any precision gap T022-T025 surface in `src/engine/summary.rs`'s sanitizer
      handling during summary composition — expected to already be correct by construction (it
      reuses Phase 1's existing per-CWE sanitizer rule matching inside T009's walk), so this task
      is verification-and-fix, not new mechanism (depends on T018, T022, T023, T024, T025).
      Verification result: all four tests passed on the first run, no gap found — precision came
      for free from reusing Phase 1's existing sanitizer-clearing logic inside summary
      computation, exactly as research.md #1 predicted. (A real composition bug *was* found and
      fixed during T015's implementation — see that task's note — but it was a sink-composition
      issue specific to CWE-079's return-value-shaped sink, not a sanitizer-precision gap.)

**Checkpoint**: precision is confirmed — cross-function findings respect same-file sanitization,
including partial and multi-hop cases, with zero regression to User Story 1's detections.

---

## Phase 5: User Story 3 - See the full path across function boundaries (Priority: P3)

**Goal**: A cross-function finding's path shows every step in true order, spanning both (or all)
functions involved, not an opaque black-box call step.

**Independent Test**: Take a finding produced by User Story 1's first acceptance scenario and
confirm the report's path includes the source, the crossing call site, and the sink, in order.

### Tests for User Story 3

- [X] T027 [P] [US3] Integration test: using the `multi_hop_chain.py` fixture (T016), a
      cross-function finding's `codeFlows` locations are strictly ordered (source, each crossing
      call, sink) with every step present, in
      `tests/integration/us3_cross_function_code_flow_order.rs`.
- [X] T028 [P] [US3] Integration test: a single-function finding's `code_flow` is unaffected by
      this feature — re-assert `tests/integration/us3_code_flow_path.rs`'s existing scenario
      against the built binary and confirm identical shape (aside from the new, uniformly-set
      `function` field), in `tests/integration/us3_single_function_unaffected.rs`. (Note:
      `us3_code_flow_path.rs` itself was also updated during T005/T018 implementation — its
      original fixture, `vuln_variant_2.py`, is no longer single-function once composed; it now
      points at `retaint_after_sanitize.py`, a genuinely single-function case, reused here too.)

### Implementation for User Story 3

- [X] T029 [US3] Verify/complete that the call-site "crossing" step (T019/research.md #5) is
      recorded as its own distinct step in the spliced `code_flow`, not merged into either the
      source or sink step (depends on T019, T027). Verified via T027 — already correct by
      construction (research.md #5's design).

**Checkpoint**: all three user stories independently pass. The feature is demoable end-to-end via
`quickstart.md`.

---

## Phase 6: Polish & Cross-Cutting Concerns

**Purpose**: Contract tests, unit tests, remaining edge cases, and the final regression/validation
pass.

- [X] T030 [P] Contract test: a new fixture
      `tests/fixtures/interprocedural/coverage_gap_budget.py` (authored specifically to exceed
      T011's work budget — e.g. a large fan-out of same-file mutually-calling functions) produces
      a `toolExecutionNotification` with `descriptor.id == "flowscope/coverage-gap"` and no
      fabricated finding for the affected function, in `tests/contract/coverage_gap_shape.rs`
      (`contracts/coverage-gap-output.md`). Resolved the M2 testability gap (flagged during
      `/speckit-analyze`) by making the work budget injectable
      (`engine::summary::compute_summaries_with_budget`) and adding a test-only
      `FLOWSCOPE_TEST_WORK_BUDGET` CLI env-var override (`src/cli/mod.rs`), since the real
      default budget is deliberately sized to never trigger on any real fixture. Also discovered
      and fixed during this task: `ScanRun.coverage_gaps` was populated but never actually
      serialized into SARIF output — added `NotificationDescriptor`/`level` to
      `sarif::model::Notification` and wired coverage gaps into `sarif::serialize::to_sarif`.
- [X] T031 [P] Contract test: a fresh scan creates `.flowscope/summary-cache.json` matching
      `contracts/summary-cache-schema.md`'s shape; a corrupted or `cache_version`-mismatched
      cache file is discarded and the scan still succeeds, in
      `tests/contract/summary_cache_schema.rs`.
- [X] T032 [P] Unit tests for SCC/fixed-point convergence (acyclic chain, a self-recursive
      function, a 2-function mutual-recursion cycle, a diamond call shape) in a
      `#[cfg(test)] mod tests` block in `src/engine/summary.rs`. Completed during Foundational
      (pulled forward per the Implementation Strategy note — only needed Phase 2's code to exist).
- [X] T033 [P] Unit tests for cache-key stability (identical input yields an identical key across
      two computations) and safe fallback on missing/corrupt/version-mismatched cache data in a
      `#[cfg(test)] mod tests` block in `src/engine/cache.rs`. Completed during Foundational
      (pulled forward, same as T032).
- [X] T034 [P] Integration test: a new fixture `tests/fixtures/interprocedural/mutual_recursion.py`
      (matching `quickstart.md`'s mutual-recursion sample) completes without hanging or crashing
      and still reports the reachable finding, in `tests/integration/recursion_termination.rs`
      (FR-005).
- [X] T035 [P] Integration test: a new fixture
      `tests/fixtures/interprocedural/independent_call_sites.py` (the same helper called once
      with a tainted argument and once with a non-tainted argument) produces exactly one
      cross-function finding, attributed to the tainted call site only, in
      `tests/integration/independent_call_sites.rs` (FR-004).
- [X] T036 [P] Integration test: scanning an unchanged file twice reuses the persisted cache on
      the second run — assert via a debug-level log signal or an injected counter that zero
      functions were recomputed from scratch on the second scan, in
      `tests/integration/cache_reuse.rs` (FR-010, SC-004). Resolved the M2 observability gap by
      adding real `reused_from_cache`/`computed_fresh` counts to `SummaryComputation` and a
      `FLOWSCOPE_DEBUG_CACHE` stderr diagnostic (`src/cli/mod.rs`), replacing the speculative
      `FLOWSCOPE_LOG=debug` placeholder `quickstart.md` originally sketched (updated to match).
- [X] T037 Regression check: run the full existing test suite (`cargo test`) unmodified and
      confirm every Phase 1 test still passes with byte-identical expectations (FR-008) — fix any
      regression T018's conservative-default replacement introduced before proceeding. Continuous
      throughout implementation (`cargo test` run after every task); final full run: 36 test
      binaries, all green, zero failures. One expected, documented, non-regression behavior
      change was found and handled: `tests/integration/us3_code_flow_path.rs`'s fixture
      (`vuln_variant_2.py`) is no longer single-function once correctly composed, so its
      monotonic-line-number assertion (a Phase-1-only-valid proxy for "in order") no longer
      universally holds; the test was repointed at a genuinely single-function fixture
      (`retaint_after_sanitize.py`), matching its own stated intent exactly.
- [X] T038 Execute `specs/004-intrafile-function-summaries/quickstart.md` end-to-end against a
      release build (`cargo build --release`) and confirm every validation scenario's expected
      outcome. All scenarios verified manually against the real binary; `quickstart.md` updated
      to point at real, committed fixtures (`tests/fixtures/interprocedural/*.py`,
      `vuln_variant_2.py`) instead of illustrative `/tmp` scratch files, and to describe the
      actual implemented `FLOWSCOPE_TEST_WORK_BUDGET`/`FLOWSCOPE_DEBUG_CACHE` mechanisms.

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: no dependencies — can start immediately.
- **Foundational (Phase 2)**: depends on Setup — BLOCKS all user stories. Mostly sequential within
  `src/engine/summary.rs` (T007→T009→T010→T011→T014 form one dependency chain); `src/engine/cache.rs`
  work (T012, T013) can proceed in parallel with the call-graph/summary chain since it's a
  different file, until T014 needs both.
- **User Stories (Phase 3-5)**: all depend on Foundational (Phase 2) completion. Unlike Phase 1's
  three genuinely-independent stories, US2 and US3 here depend on US1's composition wiring (T018,
  T019) already existing — they add verification/tests/polish on top of it, not a parallel
  implementation track (research.md #1 explains why: precision and explainability both fall out
  of the same summary-composition mechanism US1 wires in).
- **Polish (Phase 6)**: depends on all three user stories being complete.

### Within Each Phase

- Tests are written before their corresponding implementation task and MUST fail first (verify
  with `cargo test` before starting the implementation task in the same phase).
- `src/engine/model.rs` is touched by T003 and T004 sequentially (same file — not marked `[P]`
  against each other).
- `src/engine/propagate.rs` is touched by T003 and T005 sequentially (same file).
- `src/engine/summary.rs` accumulates T006 through T014, T018 (partially), T026, T029, T032 —
  mostly sequential; only T006 is marked `[P]` (against T012/T013 in `cache.rs`, a different file).

### Parallel Opportunities

- T002 (module scaffolding) has no dependency on T001 beyond both being Setup-phase.
- T006 (call graph) and T012/T013 (cache) touch different files and can proceed in parallel once
  T001/T002 are done.
- All Phase 3 tests (T015, T016, T017) are `[P]` — different files, no dependency on each other.
- All Phase 4 tests (T022-T025) are `[P]` — different files.
- All Phase 5 tests (T027, T028) are `[P]`.
- Most of Phase 6 (T030-T036) is `[P]` — independent contract/unit/integration test files; T037
  and T038 are sequential final gates run after everything else lands.

---

## Parallel Example: Foundational Phase

```bash
# Once T001/T002 (Setup) are done, these two tracks can proceed in parallel:
Task: "Build same-file function-name index and call graph in src/engine/summary.rs (T006)"
Task: "Implement content-hash cache-key computation in src/engine/cache.rs (T012)"
```

## Parallel Example: User Story 1 Tests

```bash
Task: "Integration test: vuln_variant_2.py fixtures across all 9 CWEs, tests/integration/us1_cross_function_vuln_variant_2.rs"
Task: "Integration test: 3-function chain, tests/integration/us1_cross_function_multi_hop.rs"
Task: "Integration test: no taint passed, tests/integration/us1_cross_function_no_taint.rs"
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Phase 1: Setup
2. Phase 2: Foundational — the summary engine itself; unit-test it in isolation (T032/T033 can be
   pulled forward here if desired, ahead of their Phase 6 listing, since they only need Phase 2's
   code to exist)
3. Phase 3: User Story 1 — dispatch T015-T017 (tests) then T018-T021 (implementation)
4. **STOP and VALIDATE**: run `quickstart.md`'s User Story 1 sections independently
5. Note: this increment does not yet have dedicated precision/explainability test coverage for the
   sanitization and full-path-inspection cases (US2/US3) — though research.md #1 notes the
   underlying mechanism is already precise by construction, so a US1-only increment is not
   expected to regress on those cases, only to lack explicit test coverage proving it.

### Incremental Delivery

1. Setup + Foundational → summary engine exists and is unit-tested, unused by the CLI yet.
2. + User Story 1 → cross-function detection works end-to-end (MVP).
3. + User Story 2 → precision against sanitizing helpers explicitly verified.
4. + User Story 3 → explainability of cross-function paths explicitly verified.
5. + Polish → coverage-gap/cache contract tests, remaining edge cases (recursion, independent call
   sites, cache reuse), full regression pass, quickstart validation.

### Parallel Team / Multi-Agent Strategy

1. One agent (or the team together) completes Setup + Foundational — this is the one part of this
   feature that isn't naturally story-parallel, since every story depends on the same summary
   engine.
2. At the Foundational checkpoint, User Story 1's implementation (T018-T021) is a single
   dependency chain best done by one agent/session, but its three tests (T015-T017) can be
   dispatched in parallel ahead of it.
3. Once US1's T018/T019 land, User Story 2 (tests T022-T025, fix-task T026) and User Story 3
   (tests T027-T028, verify-task T029) can proceed in parallel with each other — both depend on
   US1's composition wiring, not on each other.
4. Phase 6's contract/unit tests (T030-T036) are independent of each other and can be dispatched
   in parallel once Phase 3-5 land; T037/T038 are final sequential gates.

---

## Notes

- `[P]` tasks touch different files with no unresolved dependency between them.
- `[Story]` labels (US1/US2/US3) exist only on Phase 3-5 tasks, per the required format.
- Commit after each task or logical group; verify each story's tests fail before its
  implementation task lands, then pass after.
- Unlike Phase 1's tasks.md, this feature's Foundational phase carries more of the real
  implementation weight than usual — a deliberate consequence of the fact that detection (US1),
  precision (US2), and explainability (US3) are not three separable mechanisms here but three
  facets of one compositional summary algorithm (research.md #1). Story phases are correspondingly
  test- and verification-heavy rather than each introducing large new mechanism of their own.

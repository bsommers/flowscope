---

description: "Task list for Cross-File Interprocedural Taint via a Naming Environment"
---

# Tasks: Cross-File Interprocedural Taint via a Naming Environment

**Input**: Design documents from `/specs/005-cross-file-interprocedural-taint/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/, quickstart.md — all present.

**Tests**: Included, matching Phase 2's precedent (`specs/004-intrafile-function-summaries/tasks.md`)
and this project's constitution (Development Workflow & Quality Gates).

**Organization**: Tasks are grouped by user story (spec.md) to enable independent implementation
and testing of each story. As with Phase 2, the Foundational phase carries more of the real
mechanism than usual — unlike Phase 2 itself (which needed zero IR changes), this phase needs a
genuinely new IR capability (import parsing) and a real architectural shift (parse-all-then-analyze,
re-keying summaries by file) before any user story has something to wire in.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependency on an incomplete task)
- **[Story]**: Which user story this task belongs to (US1, US2, US3)
- Every new `tests/{contract,integration}/*.rs` file needs a matching `[[test]]` entry added to
  `Cargo.toml` — bundle that edit into the same task as writing the test file; not called out
  separately.
- Fixture files referenced below that don't already exist are authored as part of the task that
  first uses them, under `tests/fixtures/crossfile/` (a new directory, parallel to the existing
  `tests/fixtures/interprocedural/` from Phase 2).

## Path Conventions

Single Rust project — `src/`, `tests/` at repository root (unchanged from Phase 1/2;
`plan.md`'s Project Structure).

---

## Phase 1: Setup

**Purpose**: Module scaffolding. No new dependency (research.md — the naming environment is pure
logic over already-parsed IR).

- [ ] T001 Create `src/engine/naming.rs` (empty module with a module-level doc comment stating its
      purpose per `plan.md`'s Project Structure), and register it via `pub mod naming;` in
      `src/engine/mod.rs`.

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Import parsing, the naming-environment resolution algorithm, file-qualified
summaries, and the multi-file call graph — the mechanism every user story depends on. No
cross-file finding emission happens yet; this phase makes the mechanism correct and
unit-testable in isolation first, exactly as Phase 2's Foundational phase did.

**⚠️ CRITICAL**: No user story work can begin until this phase is complete.

- [ ] T002 Add an `ImportIr` struct to `src/ir/mod.rs` (`local_name`, `module_path: Vec<String>`,
      `relative_level: usize`, `original_name: Option<String>`, `is_wildcard: bool`, `line` —
      `data-model.md`) and add `SourceFile.imports: Vec<ImportIr>`.
- [ ] T003 In `src/ir/parser.rs`, parse top-level `import_statement` and `import_from_statement`
      nodes (siblings of `function_definition` in `parse_file`'s existing top-level loop) into
      `ImportIr`s: plain and aliased `import module [as alias]`, `from module import name [as
      alias]`, relative imports (count leading dots into `relative_level`, per
      `contracts/naming-environment-resolution.md`), and `from module import *` (recorded with
      `is_wildcard: true`) (research.md #2; depends on T002).
- [ ] T004 Add a `file: PathBuf` field to `CodeFlowStep` (`src/ir/dfg.rs`) and populate it at
      every `Dfg::record`/`Dfg::record_with_splice` call site and in `engine::propagate`'s
      construction sites, mirroring Phase 2's `function` field addition (`data-model.md`).
- [ ] T005 Add a `file: PathBuf` field to `FunctionSummary` (`src/engine/model.rs`) and re-key
      `SummaryTable` from `(function_name, cwe_id)` to `(file, function_name, cwe_id)`, and
      `FunctionIndex` from `function_name` to `(file, function_name)`, updating every existing
      Phase 2 lookup/construction site in `src/engine/summary.rs` and `src/engine/propagate.rs`
      accordingly (research.md #4 — two different files' same-named functions must not collide).
- [ ] T006 In `src/engine/naming.rs`, implement the naming-environment resolution algorithm per
      `contracts/naming-environment-resolution.md`: given a scan root and every scanned file's
      `ImportIr`s, resolve each import to `Resolved { target_file, target_name: Option<String> }`
      or `Unresolved` — absolute-path matching (trying both `<path>.py` and `<path>/__init__.py`),
      relative-import resolution against the *importing file's own directory*, module-level
      imports binding to a file only, `from`-imports binding to a specific function name, and
      wildcard/ambiguous-match always resolving `Unresolved`, never guessed (FR-004) (depends on
      T002, T003).
- [ ] T007 In `src/engine/cache.rs`, extend `compute_key` to also hash the function's own file
      path (relative to the scan root); bump `cache_version` to `2`; add a `file` field to
      `StoredSummary` and to each `StoredStep`
      (`contracts/summary-cache-schema-addendum.md`; depends on T005).
- [ ] T008 In `src/engine/summary.rs`, build the multi-file call graph: nodes are `(file,
      function)` pairs; edges are same-file calls (Phase 2's existing `extract_same_file_calls`,
      now file-qualified) plus cross-file calls resolved through the naming environment (T006)
      (depends on T005, T006).
- [ ] T009 In `src/engine/summary.rs`, restructure `compute_summaries`/
      `compute_summaries_with_budget` to accept every scanned file's parsed `SourceFile` at once
      (not one file at a time) and run one fixed-point pass over the whole multi-file graph from
      T008, keyed throughout by `(file, function, cwe)` (depends on T008).
- [ ] T010 In `src/engine/summary.rs`, extend the call-extraction helper used for call-graph
      edges and cache-key callee enumeration (Phase 2's `extract_same_file_calls`) to also
      recognize a call resolvable cross-file via the naming environment (T006), not only a
      same-file call by bare name (depends on T006, T008).

**Checkpoint**: multi-file summary computation is correct and unit-testable in isolation (see
T027's unit tests). The same-file-only case continues to work exactly as Phase 2 left it — nothing
in the CLI or finding-emission path consumes cross-file composition yet.

---

## Phase 3: User Story 1 - Flag taint that crosses a file boundary through an imported function (Priority: P1) 🎯 MVP

**Goal**: A same-scan source/sink pair separated by an import — of any depth, via either import
style — produces a finding with an accurate, real (not opaque) cross-file path.

**Independent Test**: Run the scanner against two files scanned together, one importing and
calling a function from the other, where that function performs a dangerous operation (or returns
tainted data), and confirm a finding is reported identifying the true flow.

### Tests for User Story 1

- [ ] T011 [P] [US1] Integration test: a new fixture pair
      `tests/fixtures/crossfile/from_import/{entry.py,utils.py}` (`entry.py`: `from utils import
      run_ping`; `utils.py`: `run_ping` calls `os.system`) produces a `CWE-078` finding whose path
      spans both files, in `tests/integration/us1_from_import.rs`.
- [ ] T012 [P] [US1] Integration test: a new fixture pair
      `tests/fixtures/crossfile/module_import/{entry.py,utils.py}` (`entry.py`: `import utils` +
      `utils.run_ping(host)`) produces the same shape of finding — confirms module-level import +
      attribute-call resolution (research.md #3), not only `from ... import`, in
      `tests/integration/us1_module_import.rs`.
- [ ] T013 [P] [US1] Integration test: a new fixture triple
      `tests/fixtures/crossfile/chain/{entry.py,forward.py,sink.py}` (mirroring Phase 2's
      `multi_hop_chain.py`, now across three files) produces one finding whose path spans all
      three files in import order, in `tests/integration/us1_import_chain.rs` (spec Acceptance
      Scenario 4).
- [ ] T014 [P] [US1] Integration test: a new fixture pair
      `tests/fixtures/crossfile/no_taint/{entry.py,utils.py}` (`entry.py` imports and calls a
      function from `utils.py` with only a literal argument) produces no cross-file finding for
      that call, in `tests/integration/us1_no_taint_cross_file.rs` (spec Acceptance Scenario 3).

### Implementation for User Story 1

- [ ] T015 [US1] In `src/engine/propagate.rs`'s call/sink evaluation (`eval_taint` and
      `check_sinks_in_expr`'s `Expr::Call` arms), when a call target isn't resolved same-file,
      consult the naming environment (T006) before falling to the conservative default — compose
      via the cross-file callee's `FunctionSummary` exactly as same-file composition already does
      (research.md #1-3; depends on T006, T009).
- [ ] T016 [US1] Emit a cross-file `Finding` when a T015 composition finds a real flow, with
      `code_flow` spliced across files using Phase 2's existing crossing-step/splice mechanism
      (`Dfg::record_with_splice`), now file-qualified via `CodeFlowStep.file` (T004; depends on
      T015).
- [ ] T017 [US1] Restructure the scan flow in `src/cli/mod.rs` from "parse file, analyze file,
      repeat" to two passes (research.md #5): parse every requested file first, collecting a
      `ScanError` for each one that fails (Phase 1's existing per-file isolation, unchanged in
      spirit); then build the naming environment and the whole-scan call graph across every
      successfully-parsed file, run one `compute_summaries` pass (T009), then run
      `analyze_function_composed` for every function in every file against the shared,
      multi-file `SummaryTable` (depends on T009, T016).
- [ ] T018 [US1] Extend `finding_to_result` in `src/sarif/serialize.rs`: embed each step's file
      into its `message.text` (Phase 2's function-embedding precedent) and set each step's own
      `physicalLocation.artifactLocation.uri` from that step's `CodeFlowStep.file` — not
      uniformly the finding's own top-level file, since a cross-file path's steps now span
      different files (`contracts/cli-interface-addendum.md`; depends on T004, T016).

**Checkpoint**: cross-file findings work end-to-end for both import styles and multi-file chains.
User Story 1's four acceptance scenarios all pass independently of US2/US3.

---

## Phase 4: User Story 2 - Don't flag flows a same-package sanitizer already neutralizes (Priority: P2)

**Goal**: An imported function that fully sanitizes untrusted data it receives does not cause a
cross-file false positive — including partial-parameter sanitization and sanitization two files
deep in an import chain.

**Independent Test**: Run the scanner against two files where an imported function fully
sanitizes the untrusted data it receives before returning it or using it, and confirm no
cross-file finding is reported for the importing file's use of that function.

### Tests for User Story 2

- [ ] T019 [P] [US2] Integration test: a new fixture pair
      `tests/fixtures/crossfile/sanitized/{entry.py,utils.py}` (`utils.py`'s imported function
      applies `shlex.quote` before its own `os.system` call) produces no cross-file finding, in
      `tests/integration/us2_cross_file_sanitizes_before_sink.rs`.
- [ ] T020 [P] [US2] Integration test: a new fixture pair
      `tests/fixtures/crossfile/sanitized_return/{entry.py,utils.py}` (the imported function
      sanitizes before returning; the importing file uses only that sanitized return value at a
      sink) produces no cross-file finding, in
      `tests/integration/us2_cross_file_sanitizes_before_return.rs`.
- [ ] T021 [P] [US2] Integration test: a new fixture pair
      `tests/fixtures/crossfile/partial_sanitized/{entry.py,utils.py}` (a two-parameter imported
      function that sanitizes only one parameter before using both at a sink) still produces a
      finding for the importing file's untrusted data reaching the unsanitized parameter, in
      `tests/integration/us2_cross_file_partial_sanitization.rs` (spec User Story 2 Acceptance
      Scenario 3).
- [ ] T022 [P] [US2] Integration test: a new fixture triple
      `tests/fixtures/crossfile/chain_sanitized/{entry.py,forward.py,sink.py}` (sanitization in
      the innermost, third file) produces no finding, in
      `tests/integration/us2_cross_file_chain_sanitization.rs`.

### Implementation for User Story 2

- [ ] T023 [US2] Fix any precision gap T019-T022 surface in the naming-environment-aware
      composition (T015) — expected to already be correct by construction (it reuses Phase 2's
      existing per-CWE sanitizer rule matching, now composed across files), so this task is
      verification-and-fix, not new mechanism (depends on T015, T019-T022).

**Checkpoint**: precision is confirmed across file boundaries, including partial and multi-file-
chain cases, with zero regression to User Story 1's detections.

---

## Phase 5: User Story 3 - See the full path across file boundaries (Priority: P3)

**Goal**: A cross-file finding's path shows every step in true order, with both the file and the
function it occurred in, spanning every file involved.

**Independent Test**: Take a finding produced by User Story 1's first acceptance scenario and
confirm the report's path names both the file and the function for every step, in order.

### Tests for User Story 3

- [ ] T024 [P] [US3] Integration test: using the `chain` fixture (T013), every step of the
      cross-file finding's path names both its file and its function, in call order, with no
      step omitted, in `tests/integration/us3_cross_file_path_attribution.rs`.
- [ ] T025 [P] [US3] Integration test: a single-file finding (Phase 1/2, e.g. reusing
      `tests/fixtures/interprocedural/multi_hop_chain.py`) is unaffected by this feature — every
      step names the same file, matching Phase 2's existing behavior, in
      `tests/integration/us3_single_file_unaffected_by_cross_file.rs`.

### Implementation for User Story 3

- [ ] T026 [US3] Verify/complete that each step's `physicalLocation.artifactLocation.uri` (T018)
      is correct across a full multi-file chain, not just its embedded `message.text` — the two
      must agree for every step (depends on T018, T024).

**Checkpoint**: all three user stories independently pass. The feature is demoable end-to-end via
`quickstart.md`.

---

## Phase 6: Polish & Cross-Cutting Concerns

**Purpose**: Contract tests, remaining edge cases, and the final regression/validation pass.

- [ ] T027 [P] Unit tests for naming-environment resolution (`contracts/naming-environment-resolution.md`'s
      rules: absolute match incl. `__init__.py`, relative-import dot-counting, module-vs-`from`
      distinction, wildcard-always-unresolved, ambiguous-match-never-guessed) in a
      `#[cfg(test)] mod tests` block in `src/engine/naming.rs`.
- [ ] T028 [P] Contract/unit test: two different files' structurally identical functions produce
      different cache keys and never cross-contaminate each other's stored path templates
      (research.md #4's collision fix) — in a `#[cfg(test)] mod tests` block in
      `src/engine/cache.rs`.
- [ ] T029 [P] Integration test: a new fixture
      `tests/fixtures/crossfile/external_import/entry.py` (imports only `os`/`shlex`, real
      stdlib, never part of the scanned set) produces no coverage-gap notification — an external
      import must never become a coverage gap, in
      `tests/integration/external_import_not_a_coverage_gap.rs` (FR-008).
- [ ] T030 [P] Integration test: a new fixture pair
      `tests/fixtures/crossfile/import_cycle/{a.py,b.py}` (mirroring Phase 2's
      `mutual_recursion.py`, now via imports between two files) completes without hanging or
      crashing, in `tests/integration/import_cycle_termination.rs` (FR-006).
- [ ] T031 [P] Integration test: scanning `tests/fixtures/interprocedural/multi_hop_chain.py`
      alone (no sibling files for it to import from) produces output byte-identical to Phase 2's
      own recorded result for that fixture, in `tests/integration/single_file_scan_unaffected.rs`
      (FR-009).
- [ ] T032 [P] Integration test: a new fixture set
      `tests/fixtures/crossfile/ambiguous_import/` (two same-named modules under different roots
      that could each satisfy the same import) resolves to unresolved, not guessed, in
      `tests/integration/ambiguous_import_not_guessed.rs` (FR-004).
- [ ] T033 Regression check: run the full existing test suite (`cargo test`) unmodified and
      confirm every Phase 1/2 test still passes with byte-identical expectations (FR-009) — fix
      any regression the CLI restructuring (T017) or the file-qualified re-keying (T005)
      introduced.
- [ ] T034 Execute `specs/005-cross-file-interprocedural-taint/quickstart.md` end-to-end against a
      release build (`cargo build --release`) and confirm every validation scenario's expected
      outcome.

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: no dependencies — can start immediately.
- **Foundational (Phase 2)**: depends on Setup — BLOCKS all user stories. Mostly sequential:
  T002→T003 (IR parsing), T005→T007 (re-keying then cache-key fix), T006 depends on T002/T003,
  T008 depends on T005/T006, T009 depends on T008, T010 depends on T006/T008. T004 (`CodeFlowStep.file`)
  is independent of the rest of Foundational and can proceed in parallel.
- **User Stories (Phase 3-5)**: all depend on Foundational (Phase 2) completion. As in Phase 2's
  own precedent, US2 and US3 depend on US1's composition wiring (T015, T016) already existing —
  they add verification/tests/polish on top of it, not a parallel implementation track.
- **Polish (Phase 6)**: depends on all three user stories being complete.

### Within Each Phase

- Tests are written before their corresponding implementation task and MUST fail first (verify
  with `cargo test` before starting the implementation task in the same phase).
- `src/engine/summary.rs` accumulates T008, T009, T010 — sequential, same file.
- `src/engine/propagate.rs` is touched by T005 (re-keying) then T015 (composition wiring) —
  sequential.
- `src/ir/mod.rs` (T002) and `src/ir/parser.rs` (T003) are sequential (same feature, dependent
  types); `src/ir/dfg.rs` (T004) is a different file, independent of both.

### Parallel Opportunities

- T004 (`CodeFlowStep.file`) can proceed in parallel with T002/T003 (import parsing) — different
  files, no shared dependency.
- All Phase 3 tests (T011-T014) are `[P]` — different fixture files, no dependency on each other.
- All Phase 4 tests (T019-T022) are `[P]`.
- All Phase 5 tests (T024-T025) are `[P]`.
- Most of Phase 6 (T027-T032) is `[P]` — independent contract/unit/integration test files; T033
  and T034 are sequential final gates run after everything else lands.

---

## Parallel Example: Foundational Phase

```bash
# Once T001 (Setup) is done, these two tracks can proceed in parallel:
Task: "Add ImportIr and SourceFile.imports in src/ir/mod.rs, then parse imports in src/ir/parser.rs (T002, T003)"
Task: "Add CodeFlowStep.file in src/ir/dfg.rs and populate it at every construction site (T004)"
```

## Parallel Example: User Story 1 Tests

```bash
Task: "Integration test: from-import cross-file detection, tests/integration/us1_from_import.rs"
Task: "Integration test: module-import + attribute-call cross-file detection, tests/integration/us1_module_import.rs"
Task: "Integration test: 3-file import chain, tests/integration/us1_import_chain.rs"
Task: "Integration test: no taint passed cross-file, tests/integration/us1_no_taint_cross_file.rs"
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Phase 1: Setup
2. Phase 2: Foundational — import parsing, naming environment, file-qualified summaries, the
   multi-file call graph; unit-test it in isolation (T027 can be pulled forward here, as Phase 2's
   own unit tests were, since it only needs Foundational's code to exist)
3. Phase 3: User Story 1 — dispatch T011-T014 (tests) then T015-T018 (implementation)
4. **STOP and VALIDATE**: run `quickstart.md`'s User Story 1 sections independently
5. Note: this increment does not yet have dedicated precision/explainability test coverage for
   the cross-file sanitization and full-path-attribution cases (US2/US3) — though the underlying
   mechanism is expected to already be precise by construction (mirroring Phase 2's own T026
   finding), only lacking explicit test coverage proving it for the cross-file case specifically.

### Incremental Delivery

1. Setup + Foundational → multi-file summary engine exists and is unit-tested, unused by the CLI
   yet (single-file scans still behave exactly as Phase 2 left them).
2. + User Story 1 → cross-file detection works end-to-end (MVP).
3. + User Story 2 → precision against cross-file sanitizers explicitly verified.
4. + User Story 3 → explainability of cross-file paths (file + function per step) explicitly
   verified.
5. + Polish → naming-environment/cache-collision contract tests, remaining edge cases (import
   cycles, external imports, ambiguous imports, single-file regression), full regression pass,
   quickstart validation.

### Parallel Team / Multi-Agent Strategy

1. One agent (or the team together) completes Setup + Foundational — as with Phase 2, this is the
   one part of this feature that isn't naturally story-parallel, since every story depends on the
   same naming environment and multi-file summary engine.
2. At the Foundational checkpoint, User Story 1's implementation (T015-T018) is a single
   dependency chain best done by one agent/session, but its four tests (T011-T014) can be
   dispatched in parallel ahead of it.
3. Once US1's T015/T016 land, User Story 2 (tests T019-T022, fix-task T023) and User Story 3
   (tests T024-T025, verify-task T026) can proceed in parallel with each other — both depend on
   US1's composition wiring, not on each other.
4. Phase 6's contract/unit/integration tests (T027-T032) are independent of each other and can be
   dispatched in parallel once Phase 3-5 land; T033/T034 are final sequential gates.

---

## Notes

- `[P]` tasks touch different files with no unresolved dependency between them.
- `[Story]` labels (US1/US2/US3) exist only on Phase 3-5 tasks, per the required format.
- Commit after each task or logical group; verify each story's tests fail before its
  implementation task lands, then pass after.
- This feature's Foundational phase is even more front-loaded than Phase 2's own was — Phase 2
  needed zero IR changes and only extended an existing per-file algorithm; this phase needs a
  genuinely new IR capability (import parsing, T002-T003) and a real architectural shift
  (parse-all-then-analyze, T009/T017; file-qualified re-keying, T005) before User Story 1 has
  anything to wire in at T015.

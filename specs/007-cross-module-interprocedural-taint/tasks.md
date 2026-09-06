---

description: "Task list for cross-module interprocedural taint via a workspace-aware naming environment"
---

# Tasks: Cross-Module Interprocedural Taint via a Workspace-Aware Naming Environment

**Input**: Design documents from `/specs/007-cross-module-interprocedural-taint/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/, quickstart.md (all present)

**Tests**: Included, following this repository's own established convention (every prior phase's
plan carries extensive `cargo test` integration coverage as a core deliverable, not an optional
extra).

**Organization**: Tasks are grouped by user story (spec.md P1-P3). Note this feature's technical
core is concentrated almost entirely in one function (`engine::naming::resolve_import`) shared by
all three stories — Foundational below therefore carries the real new logic, and User Story 1/2's
own phases are validation-only (fixtures + integration tests proving Foundational's work end to
end), exactly as `plan.md`'s Structure Decision anticipates. User Story 3 is where genuinely new,
story-specific production code lives (per-step package output).

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies)
- **[Story]**: Which user story this task belongs to (US1-US3)
- Every task names its exact file path

## Path Conventions

Single project, same crate as Phase 1-3 (`src/`, `tests/` at repository root) — no new crate, no
new top-level directory (unlike `006-evaluation-harness`'s separate `eval/`).

## Phase 1: Setup

- [X] T001 Create `tests/fixtures/crossmodule/` directory (mirrors `tests/fixtures/crossfile/`'s role for Phase 3)

**Checkpoint**: fixture scaffold exists; no engine changes yet.

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: The core multi-root/re-export resolution engine every user story depends on. No user
story can be validated before this phase completes.

**⚠️ CRITICAL**: No user story work can begin until this phase is complete.

- [X] T002 `src/cli/mod.rs`: replace `compute_scan_root` (one shared root) with `compute_package_roots` returning one root per top-level requested path (research.md #1), preserving today's single-bare-file fallback; wire the new root list into the call to `naming::build`
- [X] T003 `src/engine/naming.rs`: change `NamingEnvironment::build`'s signature from `scan_root: &Path` to `roots: &[PathBuf]`; add an `owning_root(file, roots)` longest-prefix-match helper (research.md #4) — depends on T002
- [X] T004 `src/engine/naming.rs`: extend `resolve_import`'s absolute-import branch (`relative_level == 0`) to collect candidate matches across **every** root, resolving `Unresolved` on zero or more-than-one total match (research.md #2; `contracts/multi-root-resolution-addendum.md` Rules 1 and 4) — depends on T003
- [X] T005 [P] `src/engine/naming.rs`: unit tests for multi-root absolute resolution — exactly one match in one root resolves; the same name matching in two different roots resolves `Unresolved`; zero matches across every root resolves `Unresolved` — depends on T004
- [X] T006 `src/engine/naming.rs`: reformulate relative-import resolution (`relative_level >= 1`) via `owning_root` + `__package__`-truncation into an equivalent absolute dotted path, resolved through T004's multi-root logic (research.md #3; `contracts/multi-root-resolution-addendum.md` Rule 2) — depends on T004
- [X] T007 [P] `src/engine/naming.rs`: unit tests proving T006 reproduces every one of Phase 3's existing relative-import test cases' exact expected results in the single-root case (the equivalence claim research.md #3 makes, verified directly rather than only argued in prose) — depends on T006
- [X] T008 [P] `src/engine/naming.rs`: unit test for a relative import functionally crossing into a *different* root via a shared namespace (the new capability T006 enables) — depends on T006
- [X] T009 `src/engine/naming.rs`: extend `from`-import name resolution so that when a resolved file doesn't directly define the requested name, it follows that file's own re-export of the same name (an `ImportIr.local_name` match) recursively, with a fixed depth bound and cycle detection, falling back to `Unresolved` (research.md #5; `contracts/multi-root-resolution-addendum.md` Rule 3) — depends on T004
- [X] T010 [P] `src/engine/naming.rs`: unit tests for re-export-chain following — a single-level re-export resolves; a two-level chain resolves; a cycle resolves `Unresolved` without looping; a chain exceeding the depth bound resolves `Unresolved` — depends on T009

**Checkpoint**: the core multi-root and re-export-chain resolution engine is complete and unit-tested; `flowscope scan <path>...` already wires it end to end for any number of requested top-level paths.

---

## Phase 3: User Story 1 - Flag taint that crosses a package boundary within one workspace (Priority: P1) 🎯 MVP

**Goal**: Confirm cross-package taint detection works end-to-end for absolute imports, `__init__.py` re-exports, namespace-relative imports, and any-depth multi-package chains — all delivered by Foundational; this phase is validation only.

**Independent Test**: Run the scanner against a two-package-root fixture where one package imports and calls a function from the other via a real package import, and that function performs a dangerous operation on tainted input; confirm a finding spanning both roots.

### Tests for User Story 1

- [X] T011 [P] [US1] Fixture pair (`packages/app/src/entry.py`, `packages/utils/src/utils/helpers.py`) and integration test for absolute cross-package import detection (Acceptance Scenario 1) in `tests/fixtures/crossmodule/absolute_import/` and `tests/integration/us1_cross_module_absolute_import.rs`
- [X] T012 [P] [US1] Fixture pair exercising `packages/utils/src/utils/__init__.py`'s own re-export of a submodule name, and integration test confirming resolution follows it (Acceptance Scenario 2) in `tests/fixtures/crossmodule/init_reexport/` and `tests/integration/us1_cross_module_init_reexport.rs`
- [X] T013 [P] [US1] Fixture pair sharing a common namespace (`mycompany.app`, `mycompany.utils`) connected by a relative import, and integration test confirming the namespace-crossing resolution (Acceptance Scenario 3) in `tests/fixtures/crossmodule/namespace_relative/` and `tests/integration/us1_cross_module_namespace_relative.rs`
- [X] T014 [P] [US1] Fixture pair where the imported function is never reached by untrusted data, and integration test confirming no finding is reported (Acceptance Scenario 4) in `tests/fixtures/crossmodule/no_taint/` and `tests/integration/us1_cross_module_no_taint.rs`
- [X] T015 [P] [US1] Fixture triple (`app` → `forward` → `sink`, three package roots) and integration test confirming a finding spans all three (Acceptance Scenario 5) in `tests/fixtures/crossmodule/chain/` and `tests/integration/us1_cross_module_chain.rs`

**Checkpoint**: User Story 1 is independently functional and tested — cross-package detection works for every import style the spec requires.

---

## Phase 4: User Story 2 - Don't flag flows a same-workspace sanitizer already neutralizes (Priority: P2)

**Goal**: Confirm cross-package sanitizer composition suppresses findings — delivered by Phase 2's already-existing, unmodified sanitizer logic reached through Foundational's extended naming environment; this phase is validation only.

**Independent Test**: Run the scanner against a workspace where a function in one package fully sanitizes untrusted data received from another package; confirm no finding is reported.

### Tests for User Story 2

- [X] T016 [P] [US2] Fixture pair where the callee package's function sanitizes before its own dangerous operation, and integration test confirming full suppression (Acceptance Scenario 1) in `tests/fixtures/crossmodule/sanitized/` and `tests/integration/us2_cross_module_sanitizes_before_sink.rs`
- [X] T017 [P] [US2] Fixture pair where the callee package's function sanitizes before returning, and the caller package uses only the sanitized return value, and integration test confirming suppression (Acceptance Scenario 2) in `tests/fixtures/crossmodule/sanitized_return/` and `tests/integration/us2_cross_module_sanitizes_before_return.rs`
- [X] T018 [P] [US2] Fixture pair where the callee sanitizes one of two parameters but not the other, and integration test confirming a finding is still reported for the unsanitized path (Acceptance Scenario 3) in `tests/fixtures/crossmodule/partial_sanitization/` and `tests/integration/us2_cross_module_partial_sanitization.rs`

**Checkpoint**: User Stories 1 and 2 both independently functional.

---

## Phase 5: User Story 3 - See the full path across package boundaries (Priority: P3)

**Goal**: Every step of a cross-package finding's path identifies its package, in addition to Phase 3's existing file and function identification. This is the one story with genuinely new production code.

**Independent Test**: Take a finding produced by User Story 1's first fixture and confirm the report's path includes, for every step, its package, file, and function, in true execution order.

### Implementation for User Story 3

- [X] T019 [US3] `src/engine/model.rs`: add `CodeFlowStep.package` field (`data-model.md`)
- [X] T020 [US3] Wherever `CodeFlowStep`s are constructed (`src/engine/propagate.rs`): populate `.package` via T003's `owning_root` lookup for each step's file — depends on T003, T019
- [X] T021 [US3] `src/sarif/serialize.rs`: embed each step's package in its message text, extending Phase 3's existing file-embedding precedent (`contracts/cli-interface-addendum.md`) — depends on T019

### Tests for User Story 3

- [X] T022 [P] [US3] Integration test confirming every step of a cross-package finding's path (reusing T015's three-package chain fixture) names its package, file, and function in order in `tests/integration/us3_cross_module_path_attribution.rs` — depends on T020, T021
- [X] T023 [P] [US3] Integration test confirming a single-package finding's steps all report the same package value, unaffected by this feature (Acceptance Scenario 2) in `tests/integration/us3_single_package_unaffected_by_cross_module.rs` — depends on T020, T021

**Checkpoint**: all three user stories independently functional — detection, precision, and explainability all confirmed for cross-package flows.

---

## Phase 6: Polish & Cross-Cutting Concerns

**Purpose**: Robustness and regression guarantees that apply across every user story, not specific to any one of them.

- [X] T024 [P] Fixture pair where package `a` imports from package `b` and vice versa, and integration test confirming the scan completes without hanging or crashing (FR-008) in `tests/fixtures/crossmodule/import_cycle/` and `tests/integration/cross_module_import_cycle_termination.rs`
- [X] T025 [P] Fixture importing a real third-party package name not part of the scanned workspace, and integration test confirming it stays unresolved with no crash and no coverage-gap notification (FR-010) in `tests/fixtures/crossmodule/external_dependency/` and `tests/integration/cross_module_external_dependency_not_a_coverage_gap.rs`
- [X] T026 [P] Fixture where two workspace roots both plausibly satisfy the same import, and integration test confirming it resolves `Unresolved` rather than guessed (FR-006) in `tests/fixtures/crossmodule/ambiguous_root/` and `tests/integration/cross_module_ambiguous_root_not_guessed.rs`
- [X] T027 [P] Integration test confirming a single-package scan (reusing `tests/fixtures/crossfile/chain/`) produces output identical to Phase 3's own recorded behavior for that fixture (FR-014, SC-006) in `tests/integration/cross_module_single_package_regression.rs`
- [X] T028 Run the full existing `cargo test` suite (Phase 1-3's tests, unmodified) and confirm no existing test's expected output changed (FR-011)
- [X] T029 Run `quickstart.md` end-to-end against every fixture created above and confirm each documented expected outcome
- [X] T030 `cargo fmt` and `cargo clippy` clean pass across every file this feature touched

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: no dependencies — start immediately.
- **Foundational (Phase 2)**: depends on Setup — BLOCKS every user story. T002→T003→T004 is a strict chain (each extends the previous); T005/T007/T008/T010 are unit tests that depend only on the implementation task their number follows; T006 and T009 both depend on T004 but not on each other (independent extensions of the same base resolver).
- **User Story 1 (Phase 3)**: depends on Foundational only. This is the MVP — pure validation of Foundational's work.
- **User Story 2 (Phase 4)**: depends on Foundational only — independent of User Story 1 (different fixtures, no shared new code).
- **User Story 3 (Phase 5)**: depends on Foundational (T003's `owning_root`) and benefits from User Story 1's chain fixture (T015) for its own integration test, but adds real new code of its own (T019-T021), unlike Stories 1/2.
- **Polish (Phase 6)**: depends on Foundational; T027 additionally depends on Phase 1-3 already existing (always true).

### Within Foundational

- T002 before T003 (the root-list type must exist before `naming::build`'s signature can take it).
- T003 before T004 (the helper and signature change land before the absolute-resolution behavior change).
- T004 before T005, T006, T009 (all three build on the multi-root absolute-resolution base).
- T006 before T007, T008. T009 before T010.

### Parallel Opportunities

- Foundational: T005, T007, T008, T010 are all test-only tasks in the same file (`src/engine/naming.rs`) as their respective implementation tasks — parallelizable with each other once their respective implementation task lands, though same-file edits mean careful sequencing in practice even when logically independent.
- User Story 1: T011-T015 are fully independent fixture+test pairs, parallelizable.
- User Story 2: T016-T018 are fully independent fixture+test pairs, parallelizable.
- User Story 3: T022 and T023 are independent test files, parallelizable once T019-T021 land.
- Polish: T024-T027 are fully independent fixture+test pairs, parallelizable.

---

## Parallel Example: User Story 1

```bash
# After Foundational (T002-T010) is complete, all five fixture+test pairs are independent:
Task: "Fixture + integration test for absolute cross-package import in tests/integration/us1_cross_module_absolute_import.rs"
Task: "Fixture + integration test for __init__.py re-export following in tests/integration/us1_cross_module_init_reexport.rs"
Task: "Fixture + integration test for namespace-relative import crossing in tests/integration/us1_cross_module_namespace_relative.rs"
Task: "Fixture + integration test for a never-reached import in tests/integration/us1_cross_module_no_taint.rs"
Task: "Fixture + integration test for a three-package chain in tests/integration/us1_cross_module_chain.rs"
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Complete Phase 1 (Setup) and Phase 2 (Foundational) — CRITICAL, this is where the real
   engineering work is; everything after it is validation and one small output extension.
2. Complete Phase 3 (User Story 1).
3. **STOP and VALIDATE**: run `quickstart.md`'s User Story 1 checks against a real build; confirm
   cross-package detection fires for all four import shapes (absolute, re-export, namespace,
   chain).
4. This alone already delivers BETTER_SCANNER.md §5.7's stated "ultimate goal" for detection —
   Stories 2 and 3 refine precision and explainability on top of it.

### Incremental Delivery

1. Setup + Foundational → the resolution engine exists and is unit-tested.
2. User Story 1 → validate independently → cross-package detection confirmed (MVP).
3. User Story 2 → validate independently → cross-package sanitizer composition confirmed.
4. User Story 3 → implement + validate → per-step package attribution confirmed.
5. Polish → robustness (cycles, external deps, ambiguity) and full regression confirmation.

---

## Notes

- `[P]` tasks touch different files, or the same file in a way that doesn't conflict once their
  dependency task has landed.
- `[US#]` maps a task to its user story for traceability; Setup/Foundational/Polish tasks carry no
  story label.
- Every fixture this feature adds lives under `tests/fixtures/crossmodule/` — no existing Phase
  1-3 fixture is multi-package-root (research.md #7), so none can be reused as-is for this
  feature's own new fixtures, only as the *unchanged-regression* target (T027, T028).
- Commit after each task or logical group; stop at any Checkpoint to validate independently before
  continuing.

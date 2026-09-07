---

description: "Task list for human-readable report rendering (flow diagrams and Markdown reports)"
---

# Tasks: Human-Readable Report Rendering — Flow Diagrams and Markdown Reports

**Input**: Design documents from `/specs/010-report-rendering/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/, quickstart.md (all present)

**Status**: Queued behind `specs/008-cross-service-http-taint` per this feature's own settled
prioritization (spec.md's Input section) — generated now so the design isn't lost, picked up via
`/speckit-implement` once Phase 5 ships.

**Tests**: Included, following this repository's own established convention.

**Organization**: Tasks are grouped by user story (spec.md P1-P3). Unlike every taint-detection
phase this session, this feature touches **no detection logic or IR** — Foundational below
delivers the entire rendering core (escaping, both diagram forms, the full Markdown report
assembly, and `--format markdown` CLI wiring), which is everything User Story 1 and User Story 2
need; their own phases are validation only. User Story 3 (the standalone `flowscope diagram`
subcommand) is the one story with its own new code beyond Foundational.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies)
- **[Story]**: Which user story this task belongs to (US1-US3)
- Every task names its exact file path

## Path Conventions

Single project, same crate as Phase 1-5 (`src/`, `tests/` at repository root) — no new crate. No
new test fixtures needed — this feature renders whatever `tests/fixtures/{crossfile,crossmodule,
crossservice}/` already produce.

## Phase 1: Setup

- [ ] T001 Create `src/report/` module directory with an empty `mod.rs`, `diagram.rs`, `escape.rs`; register `pub mod report;` in `src/main.rs` alongside the existing `cli`/`contracts`/`engine`/`ir`/`rules`/`sarif` modules

**Checkpoint**: module scaffold exists; no rendering logic yet.

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: The complete rendering core — escaping, both diagram forms, full Markdown report
assembly, and `--format markdown` CLI wiring. Delivers everything User Story 1 and User Story 2
need; no user story can be validated before this phase completes.

**⚠️ CRITICAL**: No user story work can begin until this phase is complete.

- [ ] T002 [P] `src/report/escape.rs`: `escape_markdown(s: &str) -> String` (backtick, pipe, angle-bracket escaping) and `escape_mermaid_label(s: &str) -> String` (quote escaping) (research.md #8)
- [ ] T003 [P] `src/report/escape.rs`: unit tests for both escape functions against pipe/backtick/angle-bracket/quote inputs, and a plain-text input that needs no escaping (unchanged) — depends on T002
- [ ] T004 `src/report/diagram.rs`: `render_ascii(steps: &[CodeFlowStep]) -> String` — vertical bordered-box chain, one box per step, `|`/`v` connectors, box width sized to its own longest content line (research.md #4; `contracts/diagram-format.md`'s ASCII form) — depends on T002 (uses shared node-content formatting)
- [ ] T005 [P] `src/report/diagram.rs`: unit tests for `render_ascii` — the minimum two-step case, a three-plus-step chain, and a step whose package/service label is present vs. absent (`roots.len() > 1` gate) — depends on T004
- [ ] T006 `src/report/diagram.rs`: `render_mermaid(steps: &[CodeFlowStep]) -> String` — a fenced ` ```mermaid ` `flowchart TD` block, positional node IDs (`n0`, `n1`, ...), quoted labels, `-->` edges in path order (research.md #5; `contracts/diagram-format.md`'s Mermaid form) — depends on T002
- [ ] T007 [P] `src/report/diagram.rs`: unit tests for `render_mermaid` — same step-count cases as T005, asserting exact expected Mermaid text for a known fixture (not just "no panic," per `contracts/diagram-format.md`'s own requirement) — depends on T006
- [ ] T008 [P] `src/report/diagram.rs`: unit test proving `render_ascii` and `render_mermaid` agree on step count, order, and content for the same `Vec<CodeFlowStep>` input (SC-002's core guarantee, verified directly) — depends on T004, T006
- [ ] T009 `src/report/mod.rs`: `render_markdown(run: &ScanRun, rules: &RuleSet, roots: &[PathBuf]) -> String` — top-level structure (`contracts/markdown-report-shape.md`): a `## Findings` section (one entry per `Finding`, embedding both diagram forms via T004/T006, or an explicit "no findings" sentence when empty), a `## Coverage Gaps` section (omitted when empty), a `## Errors` section (omitted when empty) — depends on T004, T006, T002
- [ ] T010 [P] `src/report/mod.rs`: unit tests for `render_markdown` — findings present, zero findings, a coverage gap rendered distinctly from a finding, an error rendered distinctly, and a finding's message text properly escaped — depends on T009
- [ ] T011 `src/cli/args.rs`: extend `format`'s accepted values to include `"markdown"` alongside `"sarif"` (no new flag — the existing, already-anticipated extension point, research.md #7)
- [ ] T012 `src/cli/mod.rs`: after the existing scan pipeline completes, branch on `format` — call `report::render_markdown` instead of `sarif::to_sarif`+`to_json_string` when `format == "markdown"`; `--output` behavior unchanged for either format (FR-011) — depends on T009, T011

**Checkpoint**: `flowscope scan <path>... --format markdown` is wired end to end; both diagram forms are complete, tested, and proven to agree with each other.

---

## Phase 3: User Story 1 - Read a scan's findings as a Markdown report instead of raw SARIF (Priority: P1) 🎯 MVP

**Goal**: Confirm `--format markdown` produces a correct, complete Markdown report — all delivered by Foundational; this phase is validation only.

**Independent Test**: Run a scan producing findings with `--format markdown`; confirm a well-formed Markdown document listing every finding with CWE, description, location, and path.

### Tests for User Story 1

- [ ] T013 [P] [US1] Integration test: `--format markdown` on a fixture with findings (reusing `tests/fixtures/crossfile/from_import/`) produces a Markdown document with the expected CWE heading and location (Acceptance Scenario 1) in `tests/integration/us1_report_markdown_with_findings.rs`
- [ ] T014 [P] [US1] Integration test: `--format markdown` on a fixture with zero findings produces a valid document explicitly stating no findings (Acceptance Scenario 2) in `tests/integration/us1_report_markdown_zero_findings.rs`
- [ ] T015 [P] [US1] Integration test: `--format markdown` on a fixture producing both a finding and a coverage-gap notification (reusing the existing `FLOWSCOPE_TEST_WORK_BUDGET` escape hatch) shows them in distinctly labeled sections (Acceptance Scenario 3) in `tests/integration/us1_report_markdown_coverage_gap_distinct.rs`
- [ ] T016 [P] [US1] Integration test: `--format markdown --output <path>` writes to the file, nothing to stdout (Acceptance Scenario 4) in `tests/integration/us1_report_markdown_output_flag.rs`

**Checkpoint**: User Story 1 is independently functional and tested — the Markdown report is complete and correct.

---

## Phase 4: User Story 2 - See each finding's path as a visual diagram, not just a table (Priority: P2)

**Goal**: Confirm both diagram forms are embedded in the report, agree with each other, and correctly show package/service labels for cross-boundary findings — all delivered by Foundational; this phase is validation only.

**Independent Test**: Take a finding with a multi-step path and confirm the Markdown report includes both an ASCII diagram and a matching Mermaid diagram.

### Tests for User Story 2

- [ ] T017 [P] [US2] Integration test: a multi-step finding's report includes both an ASCII diagram and a Mermaid `flowchart` block, both readable/parseable (Acceptance Scenarios 1-2) in `tests/integration/us2_report_diagrams_present.rs`
- [ ] T018 [P] [US2] Integration test: a Phase 4 cross-package finding's diagrams show the package label per step (Acceptance Scenario 3, reusing `tests/fixtures/crossmodule/chain/`) in `tests/integration/us2_report_diagram_package_label.rs`
- [ ] T019 [P] [US2] Integration test: a Phase 1 single-function (minimum two-step) finding still renders both diagram forms correctly (Acceptance Scenario 4) in `tests/integration/us2_report_diagram_minimal_case.rs`

**Checkpoint**: User Stories 1 and 2 both independently functional — the full report with diagrams works end-to-end.

---

## Phase 5: User Story 3 - Get a finding's diagram on its own, without the full report (Priority: P3)

**Goal**: A standalone `flowscope diagram` subcommand renders one finding's diagram from a prior SARIF file, matching the full report's own rendering byte-for-byte.

**Independent Test**: Given a prior scan's SARIF output and a finding selector, generate just that finding's diagram in one requested format.

### Implementation for User Story 3

- [ ] T020 [US3] `src/cli/args.rs`: add `Command::Diagram { input: PathBuf, finding: usize, format: String }` subcommand (research.md #6; exact selector shape — index-based, per `data-model.md`'s `Standalone Diagram Request`)
- [ ] T021 [US3] `src/report/diagram.rs`: a SARIF-parsing path — reads one result's `codeFlows[].threadFlows[].locations[]` from a parsed SARIF file (`serde_json`, already a dependency) and maps it into the same shared node-content shape `render_ascii`/`render_mermaid` consume, so both renderers produce identical output whether fed a live `Finding` or parsed SARIF (research.md #6) — depends on T004, T006
- [ ] T022 [US3] `src/cli/mod.rs`: `run_diagram()` entry point for the `diagram` subcommand — reads the input SARIF file, selects the requested result, renders via T021, prints to stdout; an out-of-range selector produces a clear error and non-zero exit (FR-010) — depends on T020, T021

### Tests for User Story 3

- [ ] T023 [P] [US3] Integration test: `flowscope diagram --input <sarif> --finding 0 --format mermaid` (and `--format ascii`) matches byte-for-byte the same finding's diagram as embedded in the full Markdown report for the same scan (Acceptance Scenario 1, SC-005) in `tests/integration/us3_diagram_standalone_matches_report.rs` — depends on T022
- [ ] T024 [P] [US3] Integration test: an out-of-range `--finding` selector produces a clear error, non-zero exit, never a fabricated diagram (Acceptance Scenario 2) in `tests/integration/us3_diagram_unknown_selector_errors.rs` — depends on T022

**Checkpoint**: all three user stories independently functional — full report, diagrams, and standalone diagram generation all confirmed.

---

## Phase 6: Polish & Cross-Cutting Concerns

**Purpose**: Regression guarantees that apply across every user story.

- [ ] T025 [P] Integration test confirming `--format sarif` and the unset default remain byte-identical to Phase 1-5's own existing output (FR-013) in `tests/integration/report_sarif_output_unaffected.rs`
- [ ] T026 Run the full existing `cargo test` suite (Phase 1-5's tests, unmodified) and confirm no existing test's expected output changed
- [ ] T027 Run `quickstart.md` end-to-end and confirm each documented expected outcome
- [ ] T028 `cargo fmt` and `cargo clippy` clean pass across every file this feature touched

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: no dependencies — start immediately.
- **Foundational (Phase 2)**: depends on Setup — BLOCKS every user story. T002→T003 independent of the rest; T004/T006 both depend on T002 (shared node-content formatting) but not on each other, parallelizable; T005/T007/T008 depend on their respective implementation tasks; T009 depends on T002+T004+T006; T010 depends on T009; T011 is independent (CLI arg parsing only); T012 depends on T009+T011.
- **User Story 1 (Phase 3)**: depends on Foundational only. This is the MVP.
- **User Story 2 (Phase 4)**: depends on Foundational only — independent of User Story 1.
- **User Story 3 (Phase 5)**: depends on Foundational (T004, T006 for the shared renderers) but has its own new code (T020-T022), unlike Stories 1-2.
- **Polish (Phase 6)**: depends on Foundational; T026 additionally depends on Phase 1-5 already existing (always true).

### Parallel Opportunities

- Foundational: T002/T003 can proceed in parallel with T004-T008 (escaping vs. diagram rendering are independent files until T009 needs both); T004 and T006 (ASCII vs. Mermaid) are independent of each other.
- User Story 1: T013-T016 are fully independent integration tests, parallelizable.
- User Story 2: T017-T019 are fully independent integration tests, parallelizable.
- User Story 3: T023/T024 are independent tests, parallelizable once T022 lands.
- Polish: T025 is independent of T026-T028.

---

## Parallel Example: User Story 1

```bash
# After Foundational (T002-T012) is complete, all four checks are independent:
Task: "Integration test for --format markdown with findings in tests/integration/us1_report_markdown_with_findings.rs"
Task: "Integration test for --format markdown with zero findings in tests/integration/us1_report_markdown_zero_findings.rs"
Task: "Integration test for --format markdown with a distinct coverage gap in tests/integration/us1_report_markdown_coverage_gap_distinct.rs"
Task: "Integration test for --format markdown --output in tests/integration/us1_report_markdown_output_flag.rs"
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Complete Phase 1 (Setup) and Phase 2 (Foundational) — CRITICAL, this delivers the entire
   rendering core (escaping, both diagram forms, full report assembly, CLI wiring).
2. Complete Phase 3 (User Story 1).
3. **STOP and VALIDATE**: run `quickstart.md`'s User Story 1 checks against a real build; confirm
   a complete, correct Markdown report.
4. This alone already delivers the feature's primary value — a human-readable report — with
   diagrams (User Story 2) already included as a side effect of Foundational's own design (both
   are built together since they share the same data source), and User Story 3 as a smaller,
   later addition.

### Incremental Delivery

1. Setup + Foundational → the complete rendering core exists and is unit-tested.
2. User Story 1 → validate independently → Markdown reports confirmed (MVP).
3. User Story 2 → validate independently → diagrams confirmed (already built, just validated here).
4. User Story 3 → implement + validate → standalone diagram subcommand confirmed.
5. Polish → SARIF-unaffected regression and full suite confirmation.

---

## Notes

- `[P]` tasks touch different files, or the same file in a way that doesn't conflict once their
  dependency task has landed.
- `[US#]` maps a task to its user story for traceability; Setup/Foundational/Polish tasks carry no
  story label.
- This feature reuses existing fixtures from every prior phase (`tests/fixtures/{crossfile,
  crossmodule,crossservice}/`) — no new fixture directory needed, unlike every detection-logic
  feature this session.
- Commit after each task or logical group; stop at any Checkpoint to validate independently before
  continuing.

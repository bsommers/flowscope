---

description: "Task list template for feature implementation"
---

# Tasks: Single-Function Taint Detection

**Input**: Design documents from `/specs/001-single-function-taint/`
**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/, quickstart.md (all present)

**Tests**: Included. Every user story's spec.md "Independent Test" and Acceptance Scenarios
describe concrete test behavior, and plan.md's Technical Context already commits to
fixture-based `cargo test` coverage against `bsommers/synth`'s paired samples — tests are the
mechanism by which each story's independent-testability claim is actually verified.

**Organization**: Tasks are grouped by user story (US1/US2/US3 = spec.md's P1/P2/P3) so each can
be implemented, tested, and demoed independently once Foundational is done. Task IDs are assigned
in generation order; `[P]` marks genuine file-level parallel-safety, not just "unassigned."

**Parallelism note** (per constitution's Development Workflow & Quality Gates preference for
parallel AI-agent dispatch, and this run's explicit request): task boundaries below were drawn
specifically to maximize independent, conflict-free work — most visibly by splitting the Phase 1
rule set into **one file per CWE** (`rules/python/cwe-###.yaml`) rather than plan.md's single
`rules/python.yaml` sketch, so all 9 CWEs can be authored and tested by 9 different agents at
once with zero file collisions. The rule loader (T010) reads every file in `rules/python/`, so
this is a pure organization refinement — it doesn't change the `DetectionRule` schema in
`contracts/detection-rule-schema.md`.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependency on an incomplete task)
- **[Story]**: US1, US2, or US3 — omitted for Setup/Foundational/Polish tasks

## Path Conventions

Single Rust project (plan.md "Structure Decision"): `src/`, `tests/`, `rules/`, `decisions/` at
repository root.

---

## Phase 1: Setup

**Purpose**: Project initialization — no detection logic yet.

- [ ] T001 Create the Cargo project and module skeleton: `Cargo.toml` (package `taintscope`,
      pinned dependencies `tree-sitter`, `tree-sitter-python`, `petgraph`, `serde`,
      `serde_json`, `clap` — research.md §4-6), plus empty module files
      `src/main.rs`, `src/ir/mod.rs`, `src/rules/mod.rs`, `src/engine/mod.rs`,
      `src/sarif/mod.rs`, `src/cli/mod.rs`, and directories `tests/contract/`,
      `tests/integration/`, `tests/unit/`, `rules/python/`.
- [ ] T002 [P] Add `rustfmt.toml` and `clippy.toml` lint configuration at repo root.
- [ ] T003 [P] Clone `bsommers/synth` at a pinned commit into a gitignored fixtures location
      and record the pinned commit SHA in `tests/fixtures/SYNTH_COMMIT` (Technology & Tooling
      Constraints: consumed read-only, never vendored).

**Checkpoint**: project builds (`cargo build`) with empty modules; fixture corpus available for
later test tasks.

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: The shared parsing → IR → engine → SARIF → CLI pipeline every user story depends on.
Nothing here is CWE-specific — Phase 3-5 add *content* on top of this *mechanism*.

**⚠️ CRITICAL**: No user story task may start until this phase's checkpoint is reached.

- [ ] T004 Define the shared IR node/edge types (AST + CFG + DFG shape, constitution Principle I)
      in `src/ir/mod.rs`.
- [ ] T005 Implement the `tree-sitter` + `tree-sitter-python` adapter that parses Python source
      into the IR types from T004, in `src/ir/parser.rs` (depends on T004).
- [ ] T006 Implement control-flow graph construction over the parsed IR in `src/ir/cfg.rs`
      (depends on T005).
- [ ] T007 Implement data-flow edges (assignment/parameter/call-argument flow) over the CFG in
      `src/ir/dfg.rs`, completing the CPG-style IR (depends on T006).
- [ ] T008 [P] Define the `DetectionRule` struct and its `Kind` enum (`Source` / `Propagator` /
      `Sanitizer` / `Sink`, data-model.md's closed set) in `src/rules/model.rs`.
- [ ] T009 [P] Define the `Finding`, `ScanRun`, and `ScanError` structs (data-model.md) in
      `src/engine/model.rs`.
- [ ] T010 Implement the rule-set loader over every YAML file in `rules/python/`, enforcing
      `contracts/detection-rule-schema.md`'s three load-time validations (unknown `cwe_id`
      rejected, unknown `kind` rejected, every in-scope CWE has ≥1 `source` and ≥1 `sink` rule),
      in `src/rules/loader.rs` (depends on T008).
- [ ] T011 Implement the generic intraprocedural taint-propagation engine — deterministic
      source→...→sink reachability walk over the IR, sanitizer interruption, one `Finding` per
      distinct unsanitized path (FR-001–FR-003, FR-007, FR-010) — in `src/engine/propagate.rs`
      (depends on T007, T009, T010).
- [ ] T012 [P] Define the minimal SARIF v2.1.0 typed model (`tool.driver.name`/`version`,
      `results[].ruleId`/`message`/single `location`) in `src/sarif/model.rs` (depends on T009
      only — independent of the engine internals, so parallel with T010/T011).
- [ ] T013 Implement the SARIF serializer (`ScanRun` → JSON via `serde_json`) in
      `src/sarif/serialize.rs` (depends on T012).
- [ ] T014 [P] Implement CLI argument parsing (`scan <PATH>...`, `--output`, `--format`,
      `--version`, `--help`, exit codes 0/1/2 per `contracts/cli-interface.md`) in
      `src/cli/args.rs` using `clap` (depends on T001 only — independent of the IR/engine track).
- [ ] T015 Wire the CLI entrypoint: walk requested paths, parse each file with per-file
      error isolation (FR-008), run the loaded rules through the engine, serialize to SARIF,
      write to stdout or `--output`, in `src/cli/main.rs` (depends on T005, T010, T011, T013,
      T014).
- [ ] T016 [P] Foundational test: partial-failure isolation — one unparseable file plus one
      well-formed file in the same invocation exits `0` and still reports the well-formed file's
      result (FR-008, SC-005), in `tests/integration/partial_failure.rs` (depends on T015).
- [ ] T017 [P] Foundational test: basic determinism — two runs over one small fixture file
      produce byte-identical stdout (FR-007), in `tests/integration/determinism_basic.rs`
      (depends on T015).

**Checkpoint**: `taintscope scan <file>` runs end-to-end and emits valid (if rule-less) SARIF.
User story work can now begin — and US1/US2/US3 can be staffed in parallel from here (see
Dependencies section).

---

## Phase 3: User Story 1 - Flag real taint flows, not just risky-looking calls (Priority: P1) 🎯 MVP

**Goal**: The engine reports a finding only when untrusted data actually reaches a dangerous
operation, and stays silent on already-validated code and on code with no connecting data flow.

**Independent Test**: Run the built CLI against `bsommers/synth`'s paired Python
`vuln_variant_*.py` / `negative_*.py` samples for each in-scope CWE; vulnerable samples produce a
finding, safe samples do not.

### Implementation for User Story 1

Each rule file below is fully independent of the others (different file, same shared loader from
T010) — all 9 are safe to dispatch in parallel. Each task also includes verifying the authored
pattern against the real `corpus/python/cwe-<id>-*/vuln_variant_*.py` and `negative_*.py` sample
files, not just the CWE definition — research.md §2's sink-shape table is explicitly caveated as
derived from CWE definitions and corpus slugs, not from reading every sample byte-for-byte, so
adjust the pattern if a real sample's shape differs from that table.

- [ ] T018 [P] [US1] Author CWE-020 (improper-input-validation) source/sanitizer/sink rules in
      `rules/python/cwe-020.yaml` (research.md §2).
- [ ] T019 [P] [US1] Author CWE-022 (path-traversal) rules in `rules/python/cwe-022.yaml`.
- [ ] T020 [P] [US1] Author CWE-078 (os-command-injection) rules in `rules/python/cwe-078.yaml`
      (the worked example in BETTER_SCANNER.md §5.2).
- [ ] T021 [P] [US1] Author CWE-079 (cross-site-scripting) rules in `rules/python/cwe-079.yaml`.
- [ ] T022 [P] [US1] Author CWE-089 (sql-injection) rules in `rules/python/cwe-089.yaml`.
- [ ] T023 [P] [US1] Author CWE-094 (code-injection) rules in `rules/python/cwe-094.yaml`.
- [ ] T024 [P] [US1] Author CWE-434 (unrestricted-file-upload) rules in
      `rules/python/cwe-434.yaml`.
- [ ] T025 [P] [US1] Author CWE-502 (deserialization-of-untrusted-data) rules in
      `rules/python/cwe-502.yaml`.
- [ ] T026 [P] [US1] Author CWE-918 (ssrf) rules in `rules/python/cwe-918.yaml`.

Each integration test below depends only on its own rule file (T018-T026, matched 1:1) plus the
Foundational engine — independent of every other test in this list, so all 9 are parallel-safe.

- [ ] T027 [P] [US1] Integration test for CWE-020 — vulnerable sample flagged, safe sample not
      flagged, no-data-flow-connection control not flagged (Acceptance Scenarios 1-3) — in
      `tests/integration/cwe_020.rs` (depends on T018).
- [ ] T028 [P] [US1] Integration test for CWE-022 in `tests/integration/cwe_022.rs` (depends on
      T019).
- [ ] T029 [P] [US1] Integration test for CWE-078 in `tests/integration/cwe_078.rs` (depends on
      T020).
- [ ] T030 [P] [US1] Integration test for CWE-079 in `tests/integration/cwe_079.rs` (depends on
      T021).
- [ ] T031 [P] [US1] Integration test for CWE-089 in `tests/integration/cwe_089.rs` (depends on
      T022).
- [ ] T032 [P] [US1] Integration test for CWE-094 in `tests/integration/cwe_094.rs` (depends on
      T023).
- [ ] T033 [P] [US1] Integration test for CWE-434 in `tests/integration/cwe_434.rs` (depends on
      T024).
- [ ] T034 [P] [US1] Integration test for CWE-502 in `tests/integration/cwe_502.rs` (depends on
      T025).
- [ ] T035 [P] [US1] Integration test for CWE-918 in `tests/integration/cwe_918.rs` (depends on
      T026).
- [ ] T036 [US1] Edge-case tests using the CWE-078 fixture as the representative case: re-taint
      after sanitization still flags, one tainted value reaching two sinks produces two findings,
      and a branch that's sanitized on every path but one still flags on the reachable path
      (spec.md Edge Cases) — in `tests/integration/us1_edge_cases.rs` (depends on T020).

**Checkpoint**: User Story 1 is fully functional and independently testable — this is the MVP for
*detection capability*. Note: FR-006 (full ordered code-flow path) and SC-004 (explainability via
that path) are feature-wide MUSTs, not scoped to a single story, and are **not yet satisfied** at
this checkpoint — findings carry only a single (sink) location until User Story 3 lands. Do not
represent this checkpoint as full spec compliance.

---

## Phase 4: User Story 2 - Consume results without a remapping step (Priority: P2)

**Goal**: Scan output is a schema-valid SARIF v2.1.0 document whose `ruleId`s are CWE identifiers
a consumer can use with zero translation.

**Independent Test**: Run the CLI against one known-vulnerable sample and confirm the output
validates against the SARIF v2.1.0 schema and its result's `ruleId` is a bare `CWE-###` string.

### Implementation for User Story 2

- [ ] T037 [US2] Populate `tool.driver.rules[]` dynamically from whatever `DetectionRule`s the
      loader (T010) returns at run time (`id`, `name`, `shortDescription` sourced from each
      loaded rule's `cwe_id`/`description` — never a fixed, hardcoded list of 9) in
      `src/sarif/serialize.rs` (depends only on Foundational T010 and T013 — genuinely
      independent of US1's rule-authoring progress, since it reflects whatever is loaded rather
      than assuming all 9 files already exist).
- [ ] T038 [P] [US2] Contract test: validate a sample SARIF document against the SARIF v2.1.0
      JSON schema in `tests/contract/sarif_schema.rs` (depends on T037).
- [ ] T039 [P] [US2] Contract test: assert `results[].ruleId` is always a bare `CWE-###` string,
      never an internal code, in `tests/contract/ruleid_is_cwe.rs` (depends on T037).
- [ ] T040 [P] [US2] Implement `--version`, printing the semver from `Cargo.toml`
      (research.md §7), in `src/cli/args.rs` (depends on Foundational T014 only — independent
      file from T037-T039, safe to run in parallel with them).
- [ ] T041 [P] [US2] Contract test for `--version` output shape in
      `tests/contract/version_flag.rs` (depends on T040).
- [ ] T042 [US2] Extend the SARIF serializer to emit `toolExecutionNotifications[]` for each
      per-file `ScanError` (FR-008's SARIF-level representation) in `src/sarif/serialize.rs`
      (depends on T037 — same file, sequential with it).
- [ ] T043 [P] [US2] Contract test validating the partial-failure SARIF notification shape in
      `tests/contract/partial_failure_sarif.rs` (depends on T042).

**Checkpoint**: User Stories 1 and 2 both work independently; output is SARIF-schema-valid and
remap-free.

---

## Phase 5: User Story 3 - See why a finding fired (Priority: P3)

**Goal**: Every finding's report includes the complete, ordered source-to-sink path, not just the
sink location.

**Independent Test**: Take a CWE-078 finding with an intermediate assignment and confirm the
report lists that intermediate step, in order, alongside the source and sink.

*This story only refines findings User Story 1 already produces — it can be developed in
parallel with Phase 3/4 by a different agent, since it depends only on the Foundational engine
(T011), not on US1's rule content or US2's SARIF-contract hardening.*

### Implementation for User Story 3

- [ ] T044 [US3] Extend the taint-propagation engine to record the ordered list of every node
      visited (source, each propagator hop, the sink) per `Finding`, in
      `src/engine/propagate.rs` (depends on Foundational T011).
- [ ] T045 [US3] Extend the SARIF model and serializer to emit
      `codeFlows[0].threadFlows[0].locations[]` from that recorded path in `src/sarif/model.rs`
      and `src/sarif/serialize.rs` (depends on T044 and Foundational T012/T013).
- [ ] T046 [P] [US3] Integration test: for a CWE-078 finding with an intermediate assignment,
      `codeFlows` has ≥2 ordered locations including the intermediate step, in
      `tests/integration/us3_code_flow_path.rs` (depends on T045).
- [ ] T047 [P] [US3] Contract test validating the `codeFlows` JSON shape against the worked
      example in `contracts/cli-interface.md`, in `tests/contract/codeflows_shape.rs` (depends
      on T045).

**Checkpoint**: All three user stories are independently functional.

---

## Phase 6: Polish & Cross-Cutting Concerns

**Purpose**: Whole-pipeline validation spanning every story; safe to run once Phase 3-5 land.

- [ ] T048 [P] Full-corpus determinism test: two runs over `bsommers/synth`'s entire Python
      corpus produce byte-identical SHA256 output (quickstart.md), in
      `tests/integration/determinism_full.rs`.
- [ ] T049 [P] Phase-0 sanity-floor smoke test: scan the synth Python corpus and confirm recall
      on the 9 in-scope CWEs meets or exceeds the published Semgrep/Bandit/gosec baseline via
      synth's `tools/evaluate_scanner.py` (research.md §8), in `tests/integration/phase0_smoke.rs`.
- [ ] T050 [P] `cargo clippy -- -D warnings` and `cargo fmt --check` clean across `src/` and
      `tests/`.
- [ ] T051 Execute every command in `quickstart.md` end-to-end and fix any discrepancy found.
- [ ] T052 [P] Update `README.md` with build/run instructions, linking to `quickstart.md`.
- [ ] T053 [P] Benchmark wall-clock time and peak memory across increasing input sizes (one
      file, 50 files, the full synth Python corpus) and record the results in `PERFORMANCE.md`,
      satisfying constitution Development Workflow & Quality Gates' requirement that
      wall-clock/memory scaling be tracked per phase, not assumed.
- [ ] T054 [P] Integration test: scanning a directory containing multiple fixture files (at
      least two CWEs' vulnerable/negative samples, plus one deliberately-broken file) in a
      single invocation produces one consolidated SARIF document covering every parseable file
      (FR-009, SC-005's untested directory/multi-file case), in
      `tests/integration/multi_file_directory_scan.rs`.

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: no dependencies.
- **Foundational (Phase 2)**: depends on Setup — BLOCKS all user stories.
- **User Stories (Phase 3-5)**: all depend only on Foundational, **not on each other**. US1, US2,
  and US3 touch disjoint file sets after Foundational lands (`rules/python/*.yaml` +
  `tests/integration/cwe_*.rs` for US1; `src/sarif/serialize.rs`'s driver-rules/version/
  notifications additions + `tests/contract/*` for US2; `src/engine/propagate.rs`'s path-recording
  + `src/sarif/model.rs`'s codeFlows for US3) — they can be staffed to three parallel agents the
  moment Phase 2's checkpoint is reached. (T037 was originally drafted to depend on all 9 of
  US1's rule files existing, which would have secretly broken this independence claim — it's
  fixed to read the rule set dynamically from the T010 loader instead, so US2 no longer waits on
  US1 at all.) The one remaining soft conflict is `src/sarif/serialize.rs`, touched by both
  T037/T042 (US2) and T045 (US3); either sequence those two or have the US3 agent rebase after
  US2 lands.
- **Polish (Phase 6)**: depends on Phase 3-5 being complete enough to exercise.

### Within Each User Story

- US1: rule files (T018-T026) have no dependency on each other → parallel. Each test (T027-T035)
  depends only on its matching rule file → parallel. T036 depends on T020 (CWE-078) specifically.
- US2: T037 gates T038, T039, T042 (same file, sequential edits); T040 is independent of all of
  them (different file) and its test T041 depends only on it.
- US3: strictly sequential internally (T044 → T045 → {T046, T047} in parallel).

### Parallel Opportunities

- Setup: T002, T003 in parallel after T001.
- Foundational: T008, T009, T012, T014 form a second parallel track alongside the T004→T007 IR
  chain (none of them depend on the IR being finished). T016, T017 run in parallel once T015
  lands.
- **User stories**: once Foundational's checkpoint is reached, dispatch US1, US2, and US3 as three
  parallel agents (constitution's parallel-agent-dispatch preference) — flag the
  `src/sarif/serialize.rs` soft conflict between US2 and US3 above if running them fully
  concurrently.
- Within US1: all 9 rule-authoring tasks (T018-T026) in one wave, then all 9 tests (T027-T035) in
  a second wave — 9-way parallelism twice over.
- Polish: T048, T049, T050, T052 all parallel; only T051 (manual quickstart run-through) is a
  natural last step since it exercises everything else.

---

## Parallel Example: User Story 1

```text
# Wave 1 — 9 agents, one per CWE, zero file overlap:
Task: "Author CWE-020 rules in rules/python/cwe-020.yaml"
Task: "Author CWE-022 rules in rules/python/cwe-022.yaml"
Task: "Author CWE-078 rules in rules/python/cwe-078.yaml"
Task: "Author CWE-079 rules in rules/python/cwe-079.yaml"
Task: "Author CWE-089 rules in rules/python/cwe-089.yaml"
Task: "Author CWE-094 rules in rules/python/cwe-094.yaml"
Task: "Author CWE-434 rules in rules/python/cwe-434.yaml"
Task: "Author CWE-502 rules in rules/python/cwe-502.yaml"
Task: "Author CWE-918 rules in rules/python/cwe-918.yaml"

# Wave 2 — 9 agents, one per CWE test, each depends only on its own Wave 1 task:
Task: "Integration test for CWE-020 in tests/integration/cwe_020.rs"
Task: "Integration test for CWE-022 in tests/integration/cwe_022.rs"
... (one per remaining CWE)
```

## Parallel Example: Post-Foundational Story Dispatch

```text
Agent A: Phase 3 (User Story 1) — rules/python/*.yaml, tests/integration/cwe_*.rs
Agent B: Phase 4 (User Story 2) — src/sarif/serialize.rs (driver.rules/version/notifications), tests/contract/*
Agent C: Phase 5 (User Story 3) — src/engine/propagate.rs, src/sarif/model.rs
# Sequence B before C's src/sarif/serialize.rs edit lands, or have C rebase after B merges.
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Phase 1: Setup
2. Phase 2: Foundational (blocks everything — do not parallelize story work before this checkpoint)
3. Phase 3: User Story 1 — dispatch T018-T026 in parallel, then T027-T036
4. **STOP and VALIDATE**: run `quickstart.md`'s User Story 1 section independently
5. Demo: a real vulnerable/safe pair from the synth corpus, correctly discriminated
6. Note: this increment does not yet satisfy FR-006/SC-004 (full code-flow path) — that requires
   User Story 3. Don't describe it as spec-complete, only as the detection-capability MVP.

### Incremental Delivery

1. Setup + Foundational → pipeline exists, emits empty-but-valid SARIF
2. + User Story 1 → real detections happen (MVP)
3. + User Story 2 → output is fully remap-free and schema-valid
4. + User Story 3 → findings are explainable via full code-flow paths
5. + Polish → whole-corpus determinism, Phase-0 sanity floor, docs

### Parallel Team / Multi-Agent Strategy

1. One agent (or the team together) completes Setup + Foundational.
2. At the Foundational checkpoint, dispatch three agents in parallel: US1, US2, US3 (see
   "Parallel Example: Post-Foundational Story Dispatch" above), sequencing the one shared-file
   touch point (`src/sarif/serialize.rs`, US2 before US3) rather than serializing the whole
   stories.
3. Within US1, dispatch a further 9-way parallel wave for rule authoring, then a second 9-way
   wave for tests.
4. Converge for Phase 6 Polish once all three stories land.

---

## Notes

- `[P]` tasks touch different files with no unresolved dependency between them.
- `[Story]` labels (US1/US2/US3) exist only on Phase 3-5 tasks, per the required format.
- Commit after each task or logical group; verify each story's tests fail before its
  implementation tasks land, then pass after.
- The `rules/python/` per-CWE-file split (vs. plan.md's single `rules/python.yaml` sketch) is the
  one deliberate deviation in this task breakdown, made specifically to unlock the 9-way rule
  parallelism above — the loader (T010) and schema (`contracts/detection-rule-schema.md`) are
  otherwise unchanged.

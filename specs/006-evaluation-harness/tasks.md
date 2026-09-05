---

description: "Task list for the held-out evaluation harness"
---

# Tasks: Held-Out Evaluation Harness

**Input**: Design documents from `/specs/006-evaluation-harness/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/, quickstart.md (all present)

**Tests**: Included. `plan.md`'s Testing section designates `pytest` against synthetic fixtures as
part of this feature's own deliverable, and research.md #10/FR-011 require the harness's tests to
never touch a real held-out dataset — that guarantee is itself something these tasks build and
verify, not an optional extra.

**Organization**: Tasks are grouped by user story (spec.md P1-P3) to enable independent
implementation and testing of each story.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies)
- **[Story]**: Which user story this task belongs to (US1-US4)
- Every task names its exact file path under `eval/`

## Path Conventions

Single project, second component: `eval/` (Python, ADR 0004) at the repository root, sibling to
`src/` (Rust, unmodified by this feature). `eval/tests/` holds the harness's own pytest suite.

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: `eval/` project scaffolding — no detection or scoring logic yet.

- [X] T001 Create `eval/` directory layout (`eval/`, `eval/ingest/`, `eval/tests/`, `eval/results/`) per `plan.md`'s Project Structure
- [X] T002 [P] Add `eval/pyproject.toml` configuring `pytest` (test discovery under `eval/tests/`, no third-party dependencies per ADR 0004 — stdlib only)
- [X] T003 [P] Add `eval/results/README.md` documenting the committed-report naming convention (`<dataset-version>__<flowscope-build>__<timestamp>.json`, research.md #9) and that this directory holds only summary reports, never dataset content
- [X] T004 [P] Add `eval/README.md` documenting the one-time dataset acquisition prerequisite (CVEfixes/DiverseVul/PrimeVul are external, pinned, never vendored — research.md #2, mirroring `quickstart.md`'s Prerequisites) and basic CLI usage

**Checkpoint**: `eval/` exists as a scaffolded, independent Python component; no flowscope-facing behavior yet.

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Shared data types and the flowscope-invocation plumbing every user story depends on. No user story can be implemented before this phase completes.

**⚠️ CRITICAL**: No user story work can begin until this phase is complete.

- [X] T005 Define shared entities in `eval/model.py`: `HeldOutDataset`, `ExtractedSample` (id, kind, files, label, pair_id, source_lines), `EvaluationRun`, `SampleOutcome` enum (six values per `data-model.md`), `EvaluationMetrics`, `ScalingMeasurement`, `EvaluationReport` — all per `data-model.md`
- [X] T006 [P] Implement `eval/materialize.py`: write one `ExtractedSample`'s `files` content to a scratch scan directory flowscope can be pointed at
- [X] T007 [P] Implement `eval/flowscope_runner.py`: invoke a flowscope binary via `subprocess` against a directory, parse its SARIF stdout into plain structures (`results[].ruleId`, `.locations`, `.codeFlows[].threadFlows[].locations[]`, plus `ScanRun.errors`-shaped parse warnings) — the sole point of contact with flowscope's external CLI/SARIF contract (`contracts/harness-cli-interface.md`)
- [X] T008 [P] Unit test `eval/model.py`'s entities (construction, `SampleOutcome` enum completeness) in `eval/tests/test_model.py`
- [X] T009 [US-shared] Unit test `eval/flowscope_runner.py` against the real flowscope release binary and a tiny hand-written fixture directory (reusing an existing fixture under `tests/fixtures/`, e.g. `tests/fixtures/crossfile/from_import/`) in `eval/tests/test_flowscope_runner.py`, asserting the parsed findings match the documented SARIF shape (`contracts/sample-outcome-classification.md`'s Worked Example)

**Checkpoint**: shared entities and the flowscope-invocation plumbing exist and are tested — every user story phase below builds on these without re-deriving them.

---

## Phase 3: User Story 1 - Measure real-world detection accuracy on held-out code (Priority: P1) 🎯 MVP

**Goal**: Run flowscope against a held-out, CVEfixes-derived dataset and report precision, recall, and F1 — overall and per CWE — computed from flowscope's own findings output against ground-truth labels.

**Independent Test**: Run `eval/harness.py run` against a built flowscope binary and a small CVEfixes slice; confirm the produced report's `metrics.overall.precision/recall/f1` are populated and that two runs against the same build/dataset produce identical `metrics`.

### Tests for User Story 1

- [X] T010 [P] [US1] Unit test CVEfixes ingestion (pre/post-fix whole-file pairing, `.py`-only filter, covered-CWE-only filter) against a small synthetic in-memory SQLite fixture in `eval/tests/test_cvefixes_ingest.py`
- [X] T011 [P] [US1] Unit test CWE coverage enumeration against a temporary `rules/python/`-shaped directory in `eval/tests/test_coverage.py`
- [X] T012 [P] [US1] Unit test sample-outcome classification — `true_positive`/`false_negative` (sink-step + ±3-line tolerance matching) and the `cwe_not_covered`/`parse_coverage_gap` preconditions — against synthetic flowscope-findings fixtures in `eval/tests/test_classify.py`, per `contracts/sample-outcome-classification.md`
- [X] T013 [P] [US1] Unit test precision/recall/F1 computation (overall and by-CWE, `parse_coverage_gap`/`cwe_not_covered` excluded from denominators) against synthetic `sample_outcome_counts` in `eval/tests/test_metrics.py`
- [X] T014 [US1] Integration test: `eval/harness.py run` end-to-end against a tiny synthetic CVEfixes SQLite fixture and the real flowscope release binary, asserting the report contains populated `metrics.overall.precision/recall/f1` and that two consecutive runs produce byte-identical `metrics` in `eval/tests/test_run_integration.py`

### Implementation for User Story 1

- [X] T015 [US1] Implement `eval/coverage.py`: enumerate flowscope's covered CWE classes by reading `rules/python/cwe-*.yaml` filenames (research.md #6) — read-only, never writes under `rules/`
- [X] T016 [US1] Implement `eval/ingest/cvefixes.py`: query `fixes`/`commits`/`file_change`/`cwe_classification`, filter to `.py` files and CWEs `eval/coverage.py` reports as covered, materialize paired `ExtractedSample(kind=vulnerable)`/`ExtractedSample(kind=safe)` with shared `pair_id` (research.md #3-4) — depends on T005, T015
- [X] T017 [US1] Implement `eval/classify.py`: full sample-outcome classification per `contracts/sample-outcome-classification.md` (coverage precondition via T015, parse/coverage-gap precondition, vulnerable sink-step matching, safe file-wide matching) — depends on T005, T007, T015
- [X] T018 [US1] Implement `eval/metrics.py`: `precision`/`recall`/`f1`, overall and `by_cwe`, from `sample_outcome_counts` (FR-002) — depends on T005
- [X] T019 [US1] Implement `eval/report.py`: serialize an `EvaluationReport` per `contracts/evaluation-report-schema.md` (`flowscope_build`, `dataset`, timestamps, `sample_outcome_counts`, `metrics.overall`/`metrics.by_cwe`; `scaling`/`baseline_report` emitted as empty/null placeholders, populated by User Story 3) — depends on T005
- [X] T020 [US1] Implement `eval/harness.py` `run` subcommand wiring `--flowscope-bin`/`--dataset`/`--dataset-format cvefixes`/`--dataset-version`/`--out` (`contracts/harness-cli-interface.md`): capture `flowscope --version`, ingest (T016) → materialize (T006) → scan (T007) → classify (T017) → aggregate metrics (T018) → write report (T019); exit code and stdout summary per the CLI contract — depends on T006, T007, T016-T019

**Checkpoint**: User Story 1 is fully functional and independently testable — `eval/harness.py run` produces a report with real precision/recall/F1 against a held-out CVEfixes slice.

---

## Phase 4: User Story 2 - See the false-positive rate on validated-safe code specifically (Priority: P2)

**Goal**: Report a safe-code false-positive rate as its own number, distinct from overall precision.

**Independent Test**: Run the harness against a dataset slice with safe samples; confirm `metrics.overall.safe_code_false_positive_rate` is present and reported separately from `precision`.

### Tests for User Story 2

- [X] T021 [P] [US2] Unit test `safe_code_false_positive_rate` computation (overall and by-CWE, derived from `false_positive`/`true_negative` counts) in `eval/tests/test_metrics.py` (extends T013's file)
- [X] T022 [US2] Integration test asserting the report's `metrics.overall.safe_code_false_positive_rate` field is present and numerically distinct from `metrics.overall.precision` in `eval/tests/test_run_integration.py` (extends T014's file), per `quickstart.md`'s User Story 2 check

### Implementation for User Story 2

- [X] T023 [US2] Extend `eval/metrics.py` (T018) to compute `safe_code_false_positive_rate = false_positive / (false_positive + true_negative)`, overall and per CWE
- [X] T024 [US2] Extend `eval/report.py` (T019) to include `safe_code_false_positive_rate` in both `metrics.overall` and each `metrics.by_cwe` entry per `contracts/evaluation-report-schema.md`

**Checkpoint**: User Stories 1 and 2 both work — the report distinguishes safe-code noise from overall precision.

---

## Phase 5: User Story 3 - Detect performance regressions as scanned input grows (Priority: P2)

**Goal**: Report wall-clock time and peak memory as a function of input size, and flag when a run's scaling is worse than a previously recorded baseline.

**Independent Test**: Run the harness against samples of varying size; confirm `scaling[]` entries are populated, and that comparing against a deliberately faster/lower-memory synthetic baseline produces a non-null `regression` on at least one entry.

### Tests for User Story 3

- [X] T025 [P] [US3] Unit test size-bucket assignment (by `source_lines`) and the regression-tolerance comparison (default 20%, `research.md` #8) against synthetic scaling numbers in `eval/tests/test_scaling.py`
- [X] T026 [US3] Integration test reproducing `quickstart.md`'s User Story 3 check: run against a real baseline report, then against an artificially fast/low-memory synthetic baseline, asserting at least one `scaling[]` entry has a non-null `regression` in `eval/tests/test_scaling_regression_integration.py`

### Implementation for User Story 3

- [X] T027 [US3] Implement `eval/scaling.py`: bucket `ExtractedSample`s by `source_lines`, invoke `eval/flowscope_runner.py` (T007) per bucket while timing wall-clock (`time.perf_counter`) and reading child peak memory (`resource.getrusage(RUSAGE_CHILDREN).ru_maxrss`), compare each bucket against a baseline report's matching bucket with a configurable tolerance, producing `ScalingMeasurement` entries with a `regression` field when exceeded — depends on T005, T006, T007
- [X] T028 [US3] Extend `eval/harness.py` (T020) with `--baseline` (defaulting to the latest `eval/results/` report matching the run's `dataset-version`, research.md #8) and `--scaling-tolerance` (default 20), wiring `eval/scaling.py` into the `run` pipeline
- [X] T029 [US3] Extend `eval/report.py` (T019) to populate `scaling` and `baseline_report` per `contracts/evaluation-report-schema.md`

**Checkpoint**: User Stories 1-3 all work — accuracy, safe-code precision, and performance-scaling regressions are all visible in one report.

---

## Phase 6: User Story 4 - Compare metrics across roadmap phases without re-tooling (Priority: P3)

**Goal**: Confirm the harness, unmodified, produces directly comparable reports across two different flowscope builds.

**Independent Test**: Run the harness against two different flowscope binaries with the same dataset/version and no harness changes; confirm both reports share the same top-level and `metrics` key structure.

### Tests for User Story 4

- [X] T030 [US4] Integration test running `eval/harness.py run` against two different flowscope binary paths (built from two different commits/checkouts, supplied as fixture paths or built in a setup step) with identical `--dataset`/`--dataset-version`, asserting both reports' top-level and `metrics` key sets match exactly (`contracts/evaluation-report-schema.md`) in `eval/tests/test_cross_build_comparability_integration.py`

### Implementation for User Story 4

*No new production code — Stories 1-3 already deliver this property (`flowscope_build` capture in T020, the stable schema from T019/T024/T029). T030 verifies it explicitly, matching `quickstart.md`'s own User Story 4 section, which likewise adds no new implementation step.*

**Checkpoint**: All four user stories are independently functional. The harness is ready to be run against Phase 4/5 builds unmodified once they exist (SC-004).

---

## Phase 7: Polish & Cross-Cutting Concerns

**Purpose**: Supplemental dataset formats and the feature's structural/documentation guarantees — none block any user story above.

- [X] T031 [P] Implement `eval/ingest/diversevul.py`: JSON Lines extraction (`func`/`target`/CWE fields → vulnerable/safe `ExtractedSample`s, research.md #4) — supplemental, not required for any user story's Independent Test
- [X] T032 [P] Implement `eval/ingest/primevul.py`: JSON Lines extraction, same shape as T031 (research.md #4)
- [X] T033 [P] Unit test `eval/ingest/diversevul.py` against a small synthetic JSONL fixture in `eval/tests/test_diversevul_ingest.py`
- [X] T034 [P] Unit test `eval/ingest/primevul.py` against a small synthetic JSONL fixture in `eval/tests/test_primevul_ingest.py`
- [X] T035 [P] Add `eval/tests/test_no_rule_write_path.py`: automated structural guard asserting no file under `eval/` (excluding tests) opens any path containing `rules/python` in a write mode (`w`/`a`/`x`) — the FR-011/research.md #10 guarantee, matching `quickstart.md`'s corrected anti-overfitting check
- [X] T036 Run `quickstart.md` end-to-end against a real small CVEfixes slice and record the result as the feature's first committed report in `eval/results/`

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: no dependencies — start immediately.
- **Foundational (Phase 2)**: depends on Setup — BLOCKS every user story.
- **User Story 1 (Phase 3)**: depends on Foundational only. This is the MVP.
- **User Story 2 (Phase 4)**: depends on Foundational + User Story 1's `eval/metrics.py`/`eval/report.py` (extends them; T023/T024 are additive changes to T018/T019's files, not new modules).
- **User Story 3 (Phase 5)**: depends on Foundational (T006, T007) and, for its `--baseline` default resolution and report integration, on User Story 1's `eval/harness.py`/`eval/report.py` (T020, T019). Independent of User Story 2.
- **User Story 4 (Phase 6)**: depends on User Story 1 (T020's `flowscope_build` capture) and benefits from User Story 3 having run at least once, but adds no code of its own — a verification-only phase.
- **Polish (Phase 7)**: depends on User Story 1 (`eval/coverage.py`, `eval/model.py`) for the ingestion modules' shared plumbing; otherwise independent of Stories 2-4.

### Within Each User Story

- Tests before implementation (write and confirm intent before making them pass).
- Shared entities/plumbing (`model.py`, `materialize.py`, `flowscope_runner.py`) before anything that consumes them.
- Ingestion/classification before metrics; metrics before report serialization; report serialization before the CLI that wires it all together.

### Parallel Opportunities

- Setup: T002, T003, T004 in parallel after T001.
- Foundational: T006 and T007 in parallel after T005; T008 and T009 in parallel once their targets exist.
- User Story 1 tests: T010-T013 in parallel (independent files); T014 depends on the implementation tasks existing to have something to run against, so it is written first (per TDD ordering) but only turns green after T015-T020.
- User Story 1 implementation: T015 first (T016/T017 depend on it), then T016 and T018 in parallel, then T017 (depends on T007 + T015), then T019, then T020.
- User Story 3 tests: T025 parallel with User Story 1/2 work (different files, only needs Foundational).
- Polish: T031-T035 all in parallel (independent files).

---

## Parallel Example: User Story 1

```bash
# After T005 (model.py) and T015 (coverage.py) exist:
Task: "Implement eval/ingest/cvefixes.py per research.md #3-4"
Task: "Implement eval/metrics.py per data-model.md's Evaluation Metrics"

# Test files, independent of each other:
Task: "Unit test CVEfixes ingestion in eval/tests/test_cvefixes_ingest.py"
Task: "Unit test CWE coverage enumeration in eval/tests/test_coverage.py"
Task: "Unit test sample-outcome classification in eval/tests/test_classify.py"
Task: "Unit test precision/recall/F1 computation in eval/tests/test_metrics.py"
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Complete Phase 1 (Setup) and Phase 2 (Foundational) — CRITICAL, blocks everything.
2. Complete Phase 3 (User Story 1).
3. **STOP and VALIDATE**: run `quickstart.md`'s User Story 1 section against a real small CVEfixes
   slice and the release binary; confirm precision/recall/F1 are populated and reproducible.
4. This alone already closes the gap flagged when this feature was proposed: Phases 1-3 of the
   roadmap get a real held-out accuracy number for the first time.

### Incremental Delivery

1. Setup + Foundational → foundation ready.
2. User Story 1 → validate independently → this is already useful on its own (MVP).
3. User Story 2 → validate independently → safe-code noise now visible as its own metric.
4. User Story 3 → validate independently → performance regressions now caught automatically.
5. User Story 4 → verify (no new code) → confirmed ready for Phase 4/5 reuse.
6. Polish → supplemental dataset formats, structural guard test, first committed baseline report.

---

## Deferred Follow-Up (open, not part of any user story's Independent Test)

`eval/ingest/diversevul.py` and `eval/ingest/primevul.py` (T031, T032) are implemented and unit-
tested standalone, but **not wired into `eval/harness.py`'s `run` command dispatch** — the CLI
contract already declares `--dataset-format {cvefixes|diversevul|primevul}`, but `harness.py`'s
`_INGESTERS` dict currently maps `cvefixes` only. CVEfixes' pre/post-fix pairing gives every safe
sample an unambiguous target CWE for free (research.md #3-4); an unpaired DiverseVul/PrimeVul
safe sample has no such pairing, and `classify.classify()` requires an explicit `safe_target_cwe`
for a safe sample — orchestrating that correctly needs a design decision `harness.py`'s current
paired-tuple outcome loop doesn't make: either restrict these two supplemental ingesters to only
their CWE-labeled safe records (already how both modules parse today) and pass that CWE straight
through, or implement contracts/sample-outcome-classification.md's originally-described fallback
("every covered CWE is checked in turn" for an unpaired safe sample) at real cost — one
`classify()` call per (sample, covered CWE) pair, multiplying report volume for these two sources.

- [ ] T037 Decide and document (research.md addendum) which fallback `harness.py` uses for an
  unpaired DiverseVul/PrimeVul safe sample's target CWE — the already-parsed-CWE-only shortcut
  (simpler, already what T031/T032 implement) or the full "check every covered CWE" contract
  fallback (matches `contracts/sample-outcome-classification.md`'s original wording, costs more)
- [ ] T038 Extend `eval/harness.py`'s `run` command to dispatch `--dataset-format diversevul` and
  `--dataset-format primevul` through T037's chosen design, add `diversevul`/`primevul` to
  `_INGESTERS`, and add an integration test analogous to `eval/tests/test_run_integration.py`
  using a small synthetic JSON Lines fixture

## Notes

- `[P]` tasks touch different files with no unmet dependency.
- `[US#]` maps a task to its user story for traceability; Setup/Foundational/Polish tasks carry no story label.
- `eval/`'s own tests never depend on a real CVEfixes/DiverseVul/PrimeVul download (research.md #10) — every test task above names a synthetic fixture, never a real dataset path.
- Commit after each task or logical group; stop at any Checkpoint to validate a story independently before continuing.

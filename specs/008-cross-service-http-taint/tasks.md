---

description: "Task list for cross-service interprocedural taint via HTTP/OpenAPI contracts"
---

# Tasks: Cross-Service Interprocedural Taint via HTTP/OpenAPI Contracts

**Input**: Design documents from `/specs/008-cross-service-http-taint/`

**Prerequisites**: plan.md, spec.md, research.md, data-model.md, contracts/, quickstart.md (all present)

**Tests**: Included, following this repository's own established convention (every prior phase's
plan carries extensive `cargo test` integration coverage as a core deliverable, not an optional
extra).

**Organization**: Tasks are grouped by user story (spec.md P1-P3). This feature's technical core —
recognizing an outbound HTTP call, parsing an OpenAPI contract, and resolving one against the
other — is shared by all three stories, so Foundational below carries the real new logic, and User
Story 1/2/3's own phases are validation-only (fixtures + integration tests proving Foundational's
work end to end), the same shape Phase 4's own tasks took for its core resolution engine. User
Story 3 in particular adds **no new code** — it reuses Phase 4's `CodeFlowStep.package` mechanism
outright (research.md #6).

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies)
- **[Story]**: Which user story this task belongs to (US1-US3)
- Every task names its exact file path

## Path Conventions

Single project, same crate as Phase 1-4 (`src/`, `tests/` at repository root) — no new crate.

## Phase 1: Setup

- [X] T001 Create `tests/fixtures/crossservice/` directory (mirrors `tests/fixtures/crossmodule/`'s role for Phase 4)

**Checkpoint**: fixture scaffold exists; no engine changes yet.

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: The core OpenAPI-contract-parsing and HTTP-call-resolution engine every user story
depends on. No user story can be validated before this phase completes.

**⚠️ CRITICAL**: No user story work can begin until this phase is complete.

- [X] T002 `src/ir/mod.rs`: add `DecoratorIr { name: String, first_string_arg: Option<String> }`; add `FunctionIr.decorators: Vec<DecoratorIr>` (data-model.md)
- [X] T003 `src/ir/parser.rs`: parse a function definition's `decorator` nodes into `DecoratorIr` — decorator's flattened callee name (reusing the existing `CallTarget::Dotted`-style flattening) and, when present, its first plain string-literal argument (research.md #3) — depends on T002
- [X] T004 [P] `src/ir/parser.rs`: unit tests for decorator parsing — a decorator with a string first argument is captured; a decorator with no arguments captures `first_string_arg: None`; a decorator whose first argument isn't a plain string literal also captures `None`; a function with no decorators has an empty `decorators` vec — depends on T003
- [X] T005 `src/contracts/mod.rs`, `src/contracts/openapi.rs`: parse an OpenAPI document (JSON or YAML, via `serde_json`/`serde_yaml`) into `ApiContract { endpoints: Vec<{path, method, operation_id}> }`, reading only the `paths` object; a document with no top-level `openapi: "3.x"` key (including one identified as Swagger 2.0 via its own `swagger: "2.0"` key) is rejected as an unavailable contract, never partially parsed (research.md #2)
- [X] T006 [P] `src/contracts/openapi.rs`: unit tests for OpenAPI parsing — a valid OpenAPI 3.x document (JSON and YAML) parses into the expected endpoints; a Swagger 2.0 document is rejected; a malformed/unparseable document is rejected, never panics — depends on T005
- [X] T007 `src/engine/services.rs`: recognize an outbound HTTP call site — a call whose flattened `CallTarget::Dotted` name matches a small, fixed set of known outbound-HTTP-call shapes (`requests.get`/`.post`/`.put`/`.delete`, `httpx.get`/`.post`) — as a candidate Cross-Service Call Site (research.md #4; `contracts/service-boundary-resolution.md` Rule 1)
- [X] T008 `src/engine/services.rs`: resolve a Rule 1 call site's URL/path argument (textual containment check) against every `ApiContract`'s `endpoints`, and against every scanned Package Root's decorator-tagged `functions` whose `first_string_arg` matches that same path, applying Phase 4's exact "zero or more than one match resolves `Unresolved`" discipline (`contracts/service-boundary-resolution.md` Rules 2-4) — depends on T007, T003
- [X] T009 [P] `src/engine/services.rs`: unit tests for resolution — exactly one contract endpoint + exactly one decorated handler resolves; zero handlers resolves `Unresolved`; two handlers across two roots decorated with the same path resolves `Unresolved`; zero contracts available resolves `Unresolved` — depends on T008
- [X] T010 `src/cli/mod.rs`: add a repeatable `--contract <path>` flag; parse each via `contracts::openapi` (dropping any that fail to parse or are out of dialect scope, per T005); pass the parsed `ApiContract` set into the analysis pass alongside the existing Package Root list (`contracts/cli-interface-addendum.md`) — depends on T005
- [X] T011 `src/engine/propagate.rs` (or `naming.rs`): wire `engine::services`' resolution into the existing call-target resolution path, so a resolved Cross-Service Call Site composes taint through the resolved handler's `FunctionSummary` exactly like any other resolved call (Phase 2-4's existing composition, unmodified) — depends on T008, T010

**Checkpoint**: the core OpenAPI-contract-parsing and HTTP-call-resolution engine is complete and unit-tested; `flowscope scan <path>... --contract <path>` is wired end to end.

---

## Phase 3: User Story 1 - Flag taint that crosses a service boundary via an HTTP call linked by a shared OpenAPI contract (Priority: P1) 🎯 MVP

**Goal**: Confirm cross-service taint detection works end-to-end for an outbound HTTP call linked to a decorated route handler via a shared OpenAPI contract, including multi-service chains — all delivered by Foundational; this phase is validation only.

**Independent Test**: Scan two services sharing an OpenAPI contract, where one calls an endpoint via an outbound HTTP client call with untrusted data and the other's decorated route handler performs a dangerous operation on it; confirm a finding spanning both services.

### Tests for User Story 1

- [X] T012 [P] [US1] Fixture pair (`order_service/src/entry.py` calling `requests.post(...)`, `shipping_service/src/handler.py` with a matching `@app.route(...)`-decorated handler) plus an OpenAPI contract file, and integration test for absolute HTTP cross-service detection (Acceptance Scenario 1) in `tests/fixtures/crossservice/http_basic/` and `tests/integration/us1_cross_service_http_basic.rs`
- [X] T013 [P] [US1] Fixture triple (`order` → `shipping` → `carrier`, two OpenAPI contracts) and integration test confirming a finding spans all three (Acceptance Scenario 2) in `tests/fixtures/crossservice/chain/` and `tests/integration/us1_cross_service_chain.rs`
- [X] T014 [P] [US1] Fixture pair where the linked endpoint is never reached by untrusted data, and integration test confirming no finding is reported (Acceptance Scenario 3) in `tests/fixtures/crossservice/no_taint/` and `tests/integration/us1_cross_service_no_taint.rs`
- [X] T015 [P] [US1] Integration test reusing T012's fixture but omitting `--contract`, confirming the call falls through to the conservative unresolved default rather than being fabricated (Acceptance Scenario 4) in `tests/integration/us1_cross_service_unresolved_without_contract.rs`

**Checkpoint**: User Story 1 is independently functional and tested — cross-service HTTP detection works end-to-end, including chains and the no-contract fallback.

---

## Phase 4: User Story 2 - Don't flag flows a same-boundary sanitizer already neutralizes (Priority: P2)

**Goal**: Confirm cross-service sanitizer composition suppresses findings — delivered by Phase 2's already-existing, unmodified sanitizer logic reached through Foundational's extended resolution path; this phase is validation only.

**Independent Test**: Scan two services where the caller sanitizes untrusted data before an outbound contract-linked call, or the callee's handler sanitizes it before its own dangerous operation; confirm no finding is reported.

### Tests for User Story 2

- [X] T016 [P] [US2] Fixture pair where the caller sanitizes before the outbound call, and integration test confirming suppression (Acceptance Scenario 1) in `tests/fixtures/crossservice/sanitized_by_caller/` and `tests/integration/us2_cross_service_caller_sanitizes.rs`
- [X] T017 [P] [US2] Fixture pair where the callee's handler sanitizes before its own dangerous operation, and integration test confirming suppression (Acceptance Scenario 2) in `tests/fixtures/crossservice/sanitized_by_handler/` and `tests/integration/us2_cross_service_handler_sanitizes.rs`
- [X] T018 [P] [US2] Fixture pair where the handler sanitizes one of two received parameters but not the other, and integration test confirming a finding is still reported (Acceptance Scenario 3) in `tests/fixtures/crossservice/partial_sanitization/` and `tests/integration/us2_cross_service_partial_sanitization.rs`

**Checkpoint**: User Stories 1 and 2 both independently functional.

---

## Phase 5: User Story 3 - See the full path across service boundaries (Priority: P3)

**Goal**: Confirm every step of a cross-service finding's path identifies its service, in addition to Phase 4's existing package/file/function identification. No new production code — this reuses Phase 4's `CodeFlowStep.package` mechanism outright (research.md #6, since Service == Package Root for this increment).

**Independent Test**: Take a finding produced by User Story 1's first fixture and confirm the report's path includes, for every step, its service, package, file, and function, in true execution order.

### Tests for User Story 3

- [X] T019 [P] [US3] Integration test confirming every step of a cross-service finding (reusing T012's fixture) names its service/package, file, and function in `tests/integration/us3_cross_service_path_attribution.rs`
- [X] T020 [P] [US3] Integration test confirming a same-service (non-crossing) finding's steps within a multi-service scan all report one consistent service value, mirroring Phase 4's own equivalent check in `tests/integration/us3_single_service_unaffected_by_cross_service.rs`

**Checkpoint**: all three user stories independently functional — detection, precision, and explainability all confirmed for cross-service HTTP flows.

---

## Phase 6: Polish & Cross-Cutting Concerns

**Purpose**: Robustness and regression guarantees that apply across every user story, not specific to any one of them.

- [X] T021 [P] Fixture pair where Service A's handler calls out to Service B, whose handler calls back into Service A, and integration test confirming the scan completes without hanging or crashing (FR-005) in `tests/fixtures/crossservice/call_cycle/` and `tests/integration/cross_service_call_cycle_termination.rs`
- [X] T022 [P] Fixture with a Swagger 2.0 (or malformed) contract file, and integration test confirming it's treated as unavailable — no crash, no coverage-gap notification, calls fall through to the unresolved default (Clarifications, FR-007) in `tests/fixtures/crossservice/malformed_contract/` and `tests/integration/cross_service_malformed_contract_not_a_coverage_gap.rs`
- [X] T023 [P] Fixture where two scanned services both have a handler decorated with the same contract-declared path, and integration test confirming the call resolves `Unresolved` rather than guessed (FR-003) in `tests/fixtures/crossservice/ambiguous_handler/` and `tests/integration/cross_service_ambiguous_handler_not_guessed.rs`
- [X] T024 [P] Integration test confirming a single-service scan (reusing `tests/fixtures/crossmodule/chain/`, no `--contract`) produces output identical to Phase 4's own recorded behavior (FR-010, SC-006) in `tests/integration/cross_service_single_service_regression.rs`
- [X] T025 Run the full existing `cargo test` suite (Phase 1-4's tests, unmodified) and confirm no existing test's expected output changed (FR-008)
- [X] T026 Run `quickstart.md` end-to-end against every fixture created above and confirm each documented expected outcome
- [X] T027 `cargo fmt` and `cargo clippy` clean pass across every file this feature touched

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: no dependencies — start immediately.
- **Foundational (Phase 2)**: depends on Setup — BLOCKS every user story. T002→T003→T004 is a chain (IR field, then its parser, then its tests). T005→T006 is independent of T002-T004 (contract parsing vs. IR extension are separate concerns) and can proceed in parallel with it. T007→T008→T009 depends on both T003 (decorator IR) and T005 (contract parsing). T010 depends on T005; T011 depends on T008 and T010.
- **User Story 1 (Phase 3)**: depends on Foundational only. This is the MVP — pure validation of Foundational's work.
- **User Story 2 (Phase 4)**: depends on Foundational only — independent of User Story 1 (different fixtures, no shared new code).
- **User Story 3 (Phase 5)**: depends on Foundational and benefits from User Story 1's fixture (T012) for its own integration test, but adds no new code (research.md #6).
- **Polish (Phase 6)**: depends on Foundational; T024 additionally depends on Phase 1-4 already existing (always true).

### Parallel Opportunities

- Foundational: T005/T006 (contract parsing) can proceed in parallel with T002-T004 (decorator IR) — genuinely independent concerns until T008 needs both.
- User Story 1: T012-T015 are independent fixture+test pairs, parallelizable.
- User Story 2: T016-T018 are independent fixture+test pairs, parallelizable.
- User Story 3: T019-T020 are independent test files, parallelizable.
- Polish: T021-T024 are fully independent fixture+test pairs, parallelizable.

---

## Parallel Example: User Story 1

```bash
# After Foundational (T002-T011) is complete, all four checks are independent:
Task: "Fixture + integration test for absolute HTTP cross-service detection in tests/integration/us1_cross_service_http_basic.rs"
Task: "Fixture + integration test for a three-service chain in tests/integration/us1_cross_service_chain.rs"
Task: "Fixture + integration test for a never-reached endpoint in tests/integration/us1_cross_service_no_taint.rs"
Task: "Integration test for the no-contract unresolved fallback in tests/integration/us1_cross_service_unresolved_without_contract.rs"
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Complete Phase 1 (Setup) and Phase 2 (Foundational) — CRITICAL, this is where the real
   engineering work is (decorator IR, OpenAPI parsing, HTTP call-site resolution); everything
   after it is validation.
2. Complete Phase 3 (User Story 1).
3. **STOP and VALIDATE**: run `quickstart.md`'s User Story 1 checks against a real build; confirm
   cross-service HTTP detection fires for a direct call and a multi-service chain.
4. This alone already delivers this increment's own reason for existing — validating the whole
   cross-service mechanism (contract parsing, boundary resolution, sanitizer composition, path
   attribution) on the smaller of Phase 5's two increments, ahead of the deferred gRPC work
   (`specs/009-cross-service-grpc-taint`).

### Incremental Delivery

1. Setup + Foundational → the OpenAPI-contract-parsing and HTTP-resolution engine exists and is
   unit-tested.
2. User Story 1 → validate independently → cross-service HTTP detection confirmed (MVP).
3. User Story 2 → validate independently → cross-service sanitizer composition confirmed.
4. User Story 3 → validate independently (no new code) → per-step service attribution confirmed.
5. Polish → robustness (cycles, malformed/wrong-dialect contracts, ambiguity) and full regression
   confirmation.

---

## Notes

- `[P]` tasks touch different files with no unmet dependency.
- `[US#]` maps a task to its user story for traceability; Setup/Foundational/Polish tasks carry no
  story label.
- Every fixture this feature adds lives under `tests/fixtures/crossservice/` — no existing Phase
  1-4 fixture has any OpenAPI contract or multi-service shape (research.md #8), so none can be
  reused as-is for this feature's own new fixtures, only as the *unchanged-regression* target
  (T024, T025).
- Commit after each task or logical group; stop at any Checkpoint to validate independently before
  continuing.

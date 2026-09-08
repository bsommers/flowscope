# Tasks: specs/011-framework-models-and-guard-invariants

## Phase 1: Framework Rules & Rule Models
- [ ] T001: Create framework taint rules in `rules/python/fastapi.yaml` and `rules/python/django.yaml`
- [ ] T002: In `rules/mappings/mitre.json`, add mappings for `CWE-862` (CAPEC-180 -> T1078) and `CWE-287` (CAPEC-115 -> T1078)
- [ ] T003: In `src/rules/model.rs`, add `InvariantRule`, `GuardPattern`, and `Kind::Invariant`
- [ ] T004: In `src/rules/loader.rs`, implement loading of invariant rules from `rules/invariants/`

## Phase 2: IR Decorator & Route Extraction
- [ ] T005: In `src/ir/mod.rs`, add `DecoratorIr` and `RouteInfo` to `FunctionIr`
- [ ] T006: In `src/ir/parser.rs`, parse decorated definitions to extract decorator names, keyword arguments, and dependency lists
- [ ] T007: In `src/ir/parser.rs`, add unit tests for decorator and route metadata extraction

## Phase 3: Invariant Guard Evaluation Engine
- [ ] T008: In `src/engine/invariants.rs`, implement guard evaluation for sensitive operations against extracted decorators and dependencies
- [ ] T009: In `src/engine/invariants.rs`, add unit tests for guard satisfaction and missing guard detection
- [ ] T010: In `src/cli/mod.rs` and `src/engine/propagate.rs`, integrate invariant checking into the main scan pipeline

## Phase 4: Integration Tests & Verification
- [ ] T011: Integration test `tests/integration/us1_fastapi_taint_detection.rs`
- [ ] T012: Integration test `tests/integration/us1_django_orm_taint_detection.rs`
- [ ] T013: Integration test `tests/integration/us2_missing_authorization_guard.rs`
- [ ] T014: Integration test `tests/integration/us3_protected_route_no_finding.rs`
- [ ] T015: Full existing integration test suite execution (`cargo test`)
- [ ] T016: Python evaluation harness execution (`python3 -m pytest eval/tests`)
- [ ] T017: Code formatting & clippy (`cargo fmt --check`, `cargo clippy --all-targets`)

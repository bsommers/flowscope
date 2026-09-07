# Tasks: Cross-Service Interprocedural Taint via gRPC/`.proto` Contracts

**Input**: Design documents from `/specs/009-cross-service-grpc-taint/`
**Prerequisites**: `spec.md`, `research.md`, `data-model.md`, `contracts/`, `quickstart.md`, `plan.md`

---

## Phase 1: Setup & Dependencies

- [x] T001: Add `tree-sitter-proto = "0.6.0"` to `Cargo.toml`
- [x] T002: Create `tests/fixtures/crossservice_grpc/` test fixture directory scaffold

---

## Phase 2: Foundational Core Engine

- [x] T003: In `src/ir/mod.rs`, add `is_servicer_method: bool` field to `FunctionIr`
- [x] T004: In `src/ir/parser.rs`, parse `class_definition` nodes matching `*Servicer` naming and extract method `function_definition`s into `FunctionIr` with `is_servicer_method: true`
- [x] T005: In `src/ir/parser.rs`, add unit tests for servicer class & method IR extraction
- [x] T006: In `src/contracts/mod.rs`, add `GrpcService`, `GrpcMethod`, and update `ApiContract` with `pub grpc_services: Vec<GrpcService>`
- [x] T007: In `src/contracts/grpc.rs`, implement `parse_str` using `tree-sitter-proto` to parse proto3 IDL service & RPC definitions (reject proto2 / missing syntax)
- [x] T008: In `src/contracts/grpc.rs`, add unit tests for `.proto` parsing
- [x] T009: In `src/contracts/mod.rs`, update contract loading to detect `.proto` vs OpenAPI and route accordingly
- [x] T010: In `src/engine/services.rs`, implement gRPC stub call site recognition and boundary resolution against loaded `ApiContract.grpc_services` and servicer methods
- [x] T011: In `src/engine/services.rs`, add unit tests for gRPC boundary resolution
- [x] T012: In `src/engine/propagate.rs`, wire gRPC cross-service resolution with argument-to-parameter mapping (client arg 0 $\to$ servicer param index 1 `request`)

---

## Phase 3: User Story 1 (Detection & Multi-hop Integration Tests)

- [x] T013: Integration test `tests/integration/us1_cross_service_grpc_basic.rs`
- [x] T014: Integration test `tests/integration/us1_cross_service_grpc_chain.rs` (HTTP $\to$ gRPC multi-hop)
- [x] T015: Integration test `tests/integration/us1_cross_service_grpc_no_taint.rs`
- [x] T016: Integration test `tests/integration/us1_cross_service_grpc_unresolved_without_contract.rs`

---

## Phase 4: User Story 2 (Sanitization Precision Tests)

- [x] T017: Integration test `tests/integration/us2_cross_service_grpc_caller_sanitizes.rs`
- [x] T018: Integration test `tests/integration/us2_cross_service_grpc_handler_sanitizes.rs`
- [x] T019: Integration test `tests/integration/us2_cross_service_grpc_partial_sanitization.rs`

---

## Phase 5: User Story 3 (Path Attribution & Robustness Tests)

- [x] T020: Integration test `tests/integration/us3_cross_service_grpc_path_attribution.rs`
- [x] T021: Integration test `tests/integration/cross_service_grpc_malformed_proto_not_a_coverage_gap.rs`
- [x] T022: Integration test `tests/integration/cross_service_grpc_ambiguous_handler_not_guessed.rs`

---

## Phase 6: Polish, Verification & Regression

- [x] T023: Full existing integration test suite execution (`cargo test`)
- [x] T024: Python evaluation harness execution (`python3 -m pytest eval/tests`)
- [x] T025: End-to-end quickstart validation
- [x] T026: Code formatting & clippy (`cargo fmt --check`, `cargo clippy --all-targets`)

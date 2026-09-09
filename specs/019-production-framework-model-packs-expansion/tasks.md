# Tasks: specs/019-production-framework-model-packs-expansion

## Phase 1: Declarative Model Packs & Taxonomy Definitions
- [x] T001: Create `rules/python/sqlalchemy.yaml` with SQLAlchemy 2.0 sinks and sanitizers
- [x] T002: Create `rules/python/flask.yaml` with Flask request sources, sinks, and sanitizers
- [x] T003: Update `rules/python/cwe-502.yaml` with expanded deserialization sinks
- [x] T004: Create `rules/invariants/cwe-327.yaml` for weak cryptography policy invariants
- [x] T005: Update `rules/mappings/mitre.json` with CWE-601 and CWE-327 taxonomy mappings
- [x] T006: Register CWE-327 and CWE-601 display names in `src/report/mod.rs`

## Phase 2: Engine Invariant Matching & Keyword Exemption
- [x] T007: Update `src/ir/` and `src/engine/invariants.rs` to support file-wide call invariants with `usedforsecurity=False` keyword exemptions

## Phase 3: Integration Testing & Verification
- [x] T008: Author `tests/integration/us1_sqlalchemy_taint_detection.rs`
- [x] T009: Author `tests/integration/us2_flask_taint_detection.rs`
- [x] T010: Author `tests/integration/us3_deserialization_expansion.rs`
- [x] T011: Author `tests/integration/us4_weak_cryptography_invariants.rs`
- [x] T012: Register new tests in `Cargo.toml` and verify with `cargo test`, `cargo clippy`, `cargo fmt`

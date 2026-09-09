# Plan: Phase 10 — Production Framework Model Packs Expansion

## Architectural Overview
This plan implements the SQLAlchemy 2.0 ORM, Flask Web, Deserialization Expansion, and Weak Cryptography Invariant model packs with engine keyword guard support and updated MITRE taxonomy mappings.

---

## Phase 1: Model Pack Definitions & Taxonomy Mapping
1. Create `rules/python/sqlalchemy.yaml` with sources, sinks, and sanitizers for SQLAlchemy 2.0.
2. Create `rules/python/flask.yaml` with sources, sinks, and sanitizers for the Flask ecosystem.
3. Update `rules/python/cwe-502.yaml` with additional deserialization sinks.
4. Create `rules/invariants/cwe-327.yaml` for cryptographic weakness invariants.
5. Update `rules/mappings/mitre.json` with CAPEC and ATT&CK definitions for CWE-601 and CWE-327.
6. Register CWE-327 and CWE-601 in `src/report/mod.rs` (`cwe_name`).

---

## Phase 2: Engine Keyword Exemption & Invariant Evaluation
1. Update `src/ir/parser.rs` to retain call keyword arguments in `Expr::Call` where appropriate.
2. Update `src/engine/invariants.rs` to evaluate file-wide call invariants for `CWE-327` and check for `usedforsecurity=False` exemptions.

---

## Phase 3: Integration Testing & Quality Gates
1. Author `tests/integration/us1_sqlalchemy_taint_detection.rs`.
2. Author `tests/integration/us2_flask_taint_detection.rs`.
3. Author `tests/integration/us3_deserialization_expansion.rs`.
4. Author `tests/integration/us4_weak_cryptography_invariants.rs`.
5. Register tests in `Cargo.toml`.
6. Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test`.

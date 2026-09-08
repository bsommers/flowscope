# Tasks: specs/012-state-and-csrf-invariants

## Phase 1: Rule Definitions & MITRE Taxonomies
- [ ] T001: Create invariant rules `rules/invariants/cwe-352.yaml` and `rules/invariants/cwe-798.yaml`
- [ ] T002: In `rules/mappings/mitre.json`, add mappings for `CWE-352` (CAPEC-62 -> T1204/T1189) and `CWE-798` (CAPEC-191 -> T1552/T1078)
- [ ] T003: In `src/rules/model.rs`, extend `Pattern` / `InvariantRule` to support decorator targets and secret assignments

## Phase 2: Invariant Evaluation Engine Expansion
- [ ] T004: In `src/engine/invariants.rs`, implement detection of unguarded `@csrf_exempt` on route handlers
- [ ] T005: In `src/engine/invariants.rs`, implement detection of non-trivial hardcoded secrets and credentials
- [ ] T006: In `src/engine/invariants.rs`, add unit tests for `CWE-352` and `CWE-798`

## Phase 3: Integration Tests & Verification
- [ ] T007: Integration test `tests/integration/us1_csrf_exemption_detection.rs`
- [ ] T008: Integration test `tests/integration/us2_hardcoded_secrets_detection.rs`
- [ ] T009: Integration test `tests/integration/us3_csrf_guarded_no_finding.rs`
- [ ] T010: Full test suite execution (`cargo test`)
- [ ] T011: Python evaluation harness execution (`python3 -m pytest eval/tests`)
- [ ] T012: Code formatting & clippy (`cargo fmt --check`, `cargo clippy --all-targets`)

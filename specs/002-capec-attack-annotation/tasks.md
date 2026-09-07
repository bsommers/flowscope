# Tasks: specs/002-capec-attack-annotation

## Phase 1: Mapping Dataset & Models
- [x] T001: Create external mapping data in `rules/mappings/mitre.json` for in-scope CWEs
- [x] T002: In `src/rules/model.rs`, add `AttackMappingFile`, `TaxonomyDefinition`, `CweAttackMapping`, and update `RuleSet` with `pub attack_mappings: Option<AttackMappingFile>`
- [x] T003: In `src/rules/loader.rs`, implement `load_attack_mappings` to parse `rules/mappings/mitre.json`
- [x] T004: In `src/rules/loader.rs`, add unit tests for `load_attack_mappings`

## Phase 2: SARIF Taxonomy Model & Serialization
- [x] T005: In `src/sarif/model.rs`, add `Taxonomy`, `ToolComponentReference`, and `ReportingDescriptorReference`
- [x] T006: In `src/sarif/model.rs`, update `Driver.supported_taxonomies`, `Run.taxonomies`, and `SarifResult.taxa`
- [x] T007: In `src/sarif/serialize.rs`, populate `supported_taxonomies`, `taxonomies`, and per-finding `taxa` from `rule_set.attack_mappings`
- [x] T008: In `src/sarif/serialize.rs`, add unit tests verifying taxonomy declarations and taxa emission / omission

## Phase 3: Markdown Report Annotation & CLI Wiring
- [x] T009: In `src/report/mod.rs`, render `**MITRE ATT&CK / CAPEC:** ...` annotation line when finding has attack mapping
- [x] T010: In `src/report/mod.rs`, add unit tests for markdown report attack annotation
- [x] T011: In `src/cli/mod.rs`, load attack mappings via `FLOWSCOPE_MAPPINGS_PATH` or `rules/mappings/mitre.json` and attach to `RuleSet`

## Phase 4: Verification & Integration Tests
- [x] T012: Contract test `tests/contract/sarif_taxa_schema.rs`
- [x] T013: Integration test `tests/integration/us1_capec_attack_annotation.rs`
- [x] T014: Integration test `tests/integration/us2_unmapped_cwe_omits_taxa.rs`
- [x] T015: Full existing integration test suite execution (`cargo test`)
- [x] T016: Python evaluation harness execution (`python3 -m pytest eval/tests`)
- [x] T017: Code formatting & clippy (`cargo fmt --check`, `cargo clippy --all-targets`)

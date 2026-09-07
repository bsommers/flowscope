# Implementation Plan: MITRE CAPEC and ATT&CK Finding Annotation

**Branch**: `002-capec-attack-annotation` | **Date**: 2026-09-07 | **Spec**: [spec.md](./spec.md)

---

## Summary

Enriches flowscope findings with MITRE CAPEC attack patterns and ATT&CK techniques using standard, native SARIF v2.1.0 taxonomies (`supportedTaxonomies`, `run.taxonomies`, and `result.taxa`) and Markdown report annotations.

This increment implements:
1. **Versioned Mapping Data**: External dataset in `rules/mappings/mitre.json` mapping in-scope CWEs to published CAPEC patterns and ATT&CK techniques.
2. **Rule Loader Integration**: Extends `src/rules/loader.rs` and `src/rules/model.rs` to load and hold attack mappings on `RuleSet`.
3. **SARIF Taxonomy Serialization**: Extends `src/sarif/model.rs` and `src/sarif/serialize.rs` to emit `supportedTaxonomies`, `run.taxonomies`, and `result.taxa`.
4. **Markdown Report Rendering**: Enriches Markdown reports in `src/report/mod.rs` with CAPEC/ATT&CK summary metadata per finding.
5. **Precision & Robustness**: Ensures unmapped CWEs omit `taxa` cleanly without fabrication or failure.

---

## Technical Context

- **Language**: Rust (stable).
- **Target Data**: MITRE CAPEC v3.9 & ATT&CK v14.
- **Dependencies**: Uses `serde` and `serde_json` already present in `Cargo.toml`.
- **Testing**:
  - Unit tests for mapping loading in `src/rules/loader.rs`.
  - Unit tests for SARIF taxonomy serialization in `src/sarif/serialize.rs`.
  - Contract test for SARIF taxonomy schema in `tests/contract/sarif_taxa_schema.rs`.
  - Integration tests in `tests/integration/us1_capec_attack_annotation.rs` and `tests/integration/us2_unmapped_cwe_omits_taxa.rs`.

---

## Architecture & File Structure

```
rules/
└── mappings/
    └── mitre.json       # Versioned CWE -> CAPEC -> ATT&CK relationship dataset
src/
├── rules/
│   ├── model.rs         # AttackMappingFile, TaxonomyDefinition, CweAttackMapping
│   └── loader.rs        # load_attack_mappings implementation
├── sarif/
│   ├── model.rs         # Taxonomy, ToolComponentReference, ReportingDescriptorReference
│   └── serialize.rs     # supportedTaxonomies, run.taxonomies, and result.taxa emission
├── report/
│   └── mod.rs           # Markdown report MITRE ATT&CK / CAPEC annotation line
└── cli/
    └── mod.rs           # Loads mappings and attaches to RuleSet
```

---

## Verification & Test Strategy

1. **Unit & Contract Tests**:
   - `tests/contract/sarif_taxa_schema.rs`: Validates SARIF taxonomy declarations and result taxa structure against SARIF v2.1.0 taxonomy specification.
2. **Integration Tests**:
   - `tests/integration/us1_capec_attack_annotation.rs`: Verifies mapped findings (e.g. CWE-078) contain exact CAPEC-88, T1059, T1059.004 in SARIF `result.taxa` and Markdown report.
   - `tests/integration/us2_unmapped_cwe_omits_taxa.rs`: Verifies unmapped CWE findings omit `taxa` field cleanly.
3. **Regression Tests**:
   - Run entire existing test suite (`cargo test`).
   - Run evaluation harness test suite (`python3 -m pytest eval/tests`).
   - Run `cargo clippy --all-targets` and `cargo fmt --check`.

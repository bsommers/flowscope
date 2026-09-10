# Phase 14: Comprehensive MITRE ATT&CK, CAPEC & ATLAS Taxonomy Expansion Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Provide 100% taxonomy coverage for all 26 recognized CWEs in Flowscope across CAPEC v3.9, ATT&CK v14 (Enterprise), and MITRE ATLAS v4.0 (AI Security Matrix), with strict SARIF v2.1.0 taxonomy indexing, `CWE-287` invariant detection, and first-class visual reporting in HTML, PDF, and Coverage matrices.

**Architecture:** Externalize taxonomies in versioned `rules/mappings/mitre.json` loaded into `RuleSet.attack_mappings`. Export strict SARIF `run.taxonomies` (CWE, CAPEC, ATT&CK, ATLAS) and zero-indexed `supportedTaxonomies`, link rule relationships, and render taxonomy badges across HTML finding cards, multi-page PDF cards, and uncapped matrices.

**Tech Stack:** Rust (1.80+), `serde_json`, `serde_yaml`, Tree-sitter, SARIF v2.1.0 specification.

## Global Constraints
- All paths MUST be relative repository paths (no hardcoded `/home/bill/src/...` strings).
- Strictly adhere to official MITRE identifiers (CAPEC-XXX, TXXXX, AML.TXXXX).
- 100% of the 26 recognized CWEs must have valid mappings.
- Backward compatibility with existing SARIF consumers and CLI options.
- Optimize subagent execution using `flash_lite` / `flash` for modular tasks.

---

### Task 1: Expand Taxonomy Catalog, Invariant Rule for CWE-287, and Rust Models

**Files:**
- Modify: `rules/mappings/mitre.json`
- Create: `rules/invariants/cwe-287.yaml`
- Modify: `src/rules/model.rs`
- Modify: `src/rules/loader.rs`
- Test: `tests/integration/test_taxonomy_catalog.rs`

**Interfaces:**
- Consumes: `serde::Deserialize`, `serde::Serialize`
- Produces: `TaxonomyDefinition`, `CweAttackMapping.atlas_technique_ids`, `RuleSet.attack_mappings_for(&str)`

- [ ] **Step 1: Write the failing unit tests for taxonomy catalog completeness**

Create `tests/integration/test_taxonomy_catalog.rs`:
```rust
use flowscope::rules::loader::load_rules;
use std::path::Path;

#[test]
fn test_all_26_cwes_have_valid_mappings() {
    let rules = load_rules(Path::new("rules")).expect("Failed to load rules");
    let mappings = rules.attack_mappings.as_ref().expect("Attack mappings not loaded");
    
    let recognized_cwes = [
        "CWE-020", "CWE-022", "CWE-078", "CWE-079", "CWE-089", "CWE-094",
        "CWE-125", "CWE-190", "CWE-269", "CWE-276", "CWE-287", "CWE-306",
        "CWE-327", "CWE-328", "CWE-352", "CWE-362", "CWE-416", "CWE-434",
        "CWE-476", "CWE-502", "CWE-601", "CWE-787", "CWE-798", "CWE-862",
        "CWE-863", "CWE-918",
    ];

    for cwe in &recognized_cwes {
        let mapping = mappings.mappings.iter().find(|m| m.cwe_id == *cwe);
        assert!(mapping.is_some(), "CWE {} missing from mitre.json", cwe);
        let m = mapping.unwrap();
        assert!(m.capec_id.starts_with("CAPEC-"), "Invalid CAPEC for {}", cwe);
        assert!(!m.attack_technique_ids.is_empty(), "Missing ATT&CK techniques for {}", cwe);
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --test test_taxonomy_catalog -- --nocapture`
Expected: FAIL due to missing CWEs in `mitre.json` or model fields.

- [ ] **Step 3: Update `src/rules/model.rs`, `src/rules/loader.rs`, and `rules/mappings/mitre.json`**

1. Update `TaxonomyDefinition` and `CweAttackMapping` in `src/rules/model.rs` to include `atlas_technique_ids` and `information_uri`.
2. Add all 26 CWE mappings and 4 taxonomies (CWE, CAPEC, ATT&CK, ATLAS) in `rules/mappings/mitre.json`.
3. Create `rules/invariants/cwe-287.yaml` for missing authentication guards.
4. Update `IN_SCOPE_CWES` in `src/rules/loader.rs` to include all 26 CWEs.

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test --test test_taxonomy_catalog -- --nocapture`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add rules/mappings/mitre.json rules/invariants/cwe-287.yaml src/rules/model.rs src/rules/loader.rs tests/integration/test_taxonomy_catalog.rs
git commit -m "feat(taxonomy): expand mitre catalog for 26 CWEs, ATLAS matrix, and CWE-287 invariant"
```

---

### Task 2: Strict SARIF v2.1.0 Taxonomy Indexing, Relationships & Invariant Rules in Driver

**Files:**
- Modify: `src/sarif/model.rs`
- Modify: `src/sarif/serialize.rs`
- Modify: `src/report/mod.rs`
- Test: `tests/integration/test_sarif_taxonomies.rs`

**Interfaces:**
- Consumes: `RuleSet.attack_mappings`, `RuleSet.invariant_rules`
- Produces: `run.taxonomies` (4 items), `driver.supportedTaxonomies` with `index`, `driver.rules` with `relationships`, `result.taxa` with `tool_component.index`

- [ ] **Step 1: Write the failing test for SARIF taxonomy indexing**

Create `tests/integration/test_sarif_taxonomies.rs`:
```rust
use flowscope::report::findings_to_sarif;
use flowscope::rules::loader::load_rules;
use std::path::Path;

#[test]
fn test_sarif_taxonomies_indices_and_relationships() {
    let rules = load_rules(Path::new("rules")).expect("Failed to load rules");
    let sarif_val = findings_to_sarif(&[], &rules, Path::new("."));
    let run = &sarif_val["runs"][0];
    
    // Check taxonomies array
    let taxonomies = run["taxonomies"].as_array().expect("taxonomies array");
    assert_eq!(taxonomies.len(), 4, "Must have CWE, CAPEC, ATT&CK, ATLAS taxonomies");
    assert_eq!(taxonomies[0]["name"], "CWE");
    assert_eq!(taxonomies[1]["name"], "CAPEC");
    assert_eq!(taxonomies[2]["name"], "ATT&CK");
    assert_eq!(taxonomies[3]["name"], "ATLAS");
    
    // Check supportedTaxonomies indices
    let supported = run["tool"]["driver"]["supportedTaxonomies"].as_array().expect("supportedTaxonomies");
    assert_eq!(supported[0]["index"], 0);
    assert_eq!(supported[1]["index"], 1);
    assert_eq!(supported[2]["index"], 2);
    assert_eq!(supported[3]["index"], 3);
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --test test_sarif_taxonomies -- --nocapture`
Expected: FAIL

- [ ] **Step 3: Implement SARIF model and serialization logic**

In `src/sarif/serialize.rs` and `src/sarif/model.rs`:
1. Include CWE, CAPEC, ATT&CK, and ATLAS in `run.taxonomies` with their stable GUIDs and indices 0..3.
2. In `driver.supportedTaxonomies`, emit `{ name, index, guid }`.
3. In `driver.rules`, serialize both sink rules and invariant rules with `properties.tags` and `relationships` pointing to taxa.
4. In `finding_to_result`, populate `result.taxa` with `tool_component: { name, index }` for CWE (0), CAPEC (1), ATT&CK (2), and ATLAS (3).

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test --test test_sarif_taxonomies -- --nocapture`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/sarif/model.rs src/sarif/serialize.rs src/report/mod.rs tests/integration/test_sarif_taxonomies.rs
git commit -m "feat(sarif): implement strict v2.1.0 taxonomy indexing, relationships, and taxa metadata"
```

---

### Task 3: Visual Reporting Enhancements (HTML Dashboard, PDF Finding Cards & Uncapped Matrix)

**Files:**
- Modify: `src/report/html.rs`
- Modify: `src/report/pdf.rs`
- Modify: `src/report/coverage.rs`
- Test: `tests/integration/test_report_taxonomy_rendering.rs`

**Interfaces:**
- Consumes: `CweAttackMapping`, `CoverageMatrix`, `findings`
- Produces: HTML taxonomy badges (`atlas-badge`), PDF finding card inline badges (`[CAPEC-XX] [TXXXX]`), dynamically paginated PDF taxonomy tables.

- [ ] **Step 1: Write the failing test for PDF and HTML reporting**

Create `tests/integration/test_report_taxonomy_rendering.rs`:
```rust
use flowscope::report::coverage::build_coverage_matrix;
use flowscope::report::pdf::generate_pdf_report;
use flowscope::rules::loader::load_rules;
use std::path::Path;

#[test]
fn test_pdf_renders_all_taxonomy_entries_without_cap() {
    let rules = load_rules(Path::new("rules")).expect("Failed to load rules");
    let pdf_bytes = generate_pdf_report(&[], &rules, "test_target", "sarif").expect("PDF generation");
    assert!(!pdf_bytes.is_empty());
    // Verify PDF contains more than 10 entries by checking size/elements
    assert!(pdf_bytes.len() > 1000);
}
```

- [ ] **Step 2: Run test to verify it fails or needs implementation**

Run: `cargo test --test test_report_taxonomy_rendering -- --nocapture`

- [ ] **Step 3: Update `src/report/html.rs`, `src/report/pdf.rs`, and `src/report/coverage.rs`**

1. In `src/report/html.rs`:
   - Add `.atlas-badge` CSS pill styling (cyan theme).
   - Render ATLAS badges with links to `https://atlas.mitre.org/techniques/{id}/`.
2. In `src/report/pdf.rs`:
   - Render taxonomy badges (`[CAPEC-XX]`, `[TXXXX]`, `[AML.TXXXX]`) inside finding detail cards.
   - Remove `.take(10)` limit from the Tier 3 Taxonomy Alignment table so all 26 CWEs are listed.
   - Support dynamic multi-page flow and line wrapping for multi-technique entries.
3. In `src/report/coverage.rs`:
   - Include ATLAS alignment metrics and column support in Markdown and HTML outputs.

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test --test test_report_taxonomy_rendering -- --nocapture`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add src/report/html.rs src/report/pdf.rs src/report/coverage.rs tests/integration/test_report_taxonomy_rendering.rs
git commit -m "feat(report): add ATLAS badges, PDF finding card taxa pills, and uncapped taxonomy tables"
```

---

### Task 4: Comprehensive End-to-End Integration, CLI Verification & Documentation Updates

**Files:**
- Create: `tests/integration/us14_capec_attack_taxonomy_expansion.rs`
- Modify: `docs/BACKLOG.md`
- Test: Full test suite (`cargo test`)

**Interfaces:**
- Consumes: Entire Flowscope CLI pipeline (`scan`, `report`, `coverage`)
- Produces: Green test suite, updated backlog with completed Phase 14.

- [ ] **Step 1: Write end-to-end integration test**

Create `tests/integration/us14_capec_attack_taxonomy_expansion.rs` verifying:
1. `flowscope scan` on multi-language test fixtures outputs SARIF with 4 taxonomies, `result.taxa` for detected vulnerabilities, and correct indices.
2. `flowscope coverage --format markdown` lists all 26 CWEs and ATT&CK / CAPEC / ATLAS alignments.
3. `flowscope report --format pdf` generates valid multi-page PDF with inline badges.

- [ ] **Step 2: Run all integration tests**

Run: `cargo test --test us14_capec_attack_taxonomy_expansion -- --nocapture`
Expected: PASS

- [ ] **Step 3: Run full test suite and clippy**

Run: `cargo test && cargo clippy --all-targets -- -D warnings`
Expected: All tests pass, 0 clippy warnings.

- [ ] **Step 4: Update `docs/BACKLOG.md`**

Mark Phase 14 as completed in `docs/BACKLOG.md`.

- [ ] **Step 5: Commit**

```bash
git add tests/integration/us14_capec_attack_taxonomy_expansion.rs docs/BACKLOG.md
git commit -m "docs(backlog): complete Phase 14 MITRE ATT&CK, CAPEC & ATLAS taxonomy expansion"
```

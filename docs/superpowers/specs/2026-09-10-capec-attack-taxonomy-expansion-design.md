# Design Specification: Comprehensive MITRE ATT&CK, CAPEC & ATLAS Taxonomy Expansion

**Feature**: Phase 14 — Comprehensive MITRE ATT&CK, CAPEC & ATLAS Taxonomy Expansion  
**Date**: 2026-09-10  
**Status**: Approved Specification  
**Document**: `docs/superpowers/specs/2026-09-10-capec-attack-taxonomy-expansion-design.md`  

---

## 1. Overview & Objective

Flowscope's static analysis engine currently identifies vulnerabilities across Python, TypeScript/JavaScript, and Go codebases, mapping them to Common Weakness Enumeration (CWE) identifiers. While preliminary mappings exist for a subset of CWEs to CAPEC and ATT&CK in `rules/mappings/mitre.json`, the taxonomy coverage is partial, lacks MITRE ATLAS (AI/ML threat matrix) definitions, misses Invariant rules in SARIF `driver.rules`, omits taxonomy indices in SARIF v2.1.0 output, and caps taxonomy reporting in PDF summaries.

This feature delivers:
1. **100% Taxonomy Coverage**: Complete mapping for all 26 recognized CWEs in Flowscope across CAPEC v3.9, ATT&CK v14 (Enterprise), and MITRE ATLAS v4.0 (AI Security Matrix).
2. **`CWE-287` Invariant Rule**: New rule for detecting unauthenticated endpoints and missing authentication guards.
3. **Strict SARIF v2.1.0 Taxonomy Conformance**: Full `run.taxonomies` definitions (CWE, CAPEC, ATT&CK, ATLAS), zero-indexed `driver.supportedTaxonomies`, rule-level `relationships` and `properties.tags`, and index-linked `result.taxa`.
4. **First-Class Multi-Format Visual Reporting**:
   - Finding cards in PDF reports with taxonomy badge pills and an uncapped paginated taxonomy matrix.
   - HTML dashboard with dedicated ATLAS badge styling and filtered views.
   - Coverage matrix with multi-taxonomy KPIs.

---

## 2. Architecture & Data Structures

### 2.1 Taxonomy Definition Schema (`rules/mappings/mitre.json`)
The external JSON taxonomy file will contain:
- `version`: String identifier (e.g., `"mitre-capec-3.9-attack-v14-atlas-4.0"`).
- `taxonomies`: List of taxonomy descriptors:
  - `name`: Taxonomy name (`"CWE"`, `"CAPEC"`, `"ATT&CK"`, `"ATLAS"`).
  - `version`: Taxonomy version.
  - `organization`: `"MITRE"`.
  - `guid`: Stable UUID for the taxonomy.
  - `informationUri`: Link to the canonical definition base URL.
- `mappings`: Array of `CweAttackMapping` objects covering all 26 recognized CWEs:
  - `cwe_id`: Canonical CWE identifier (e.g. `"CWE-089"`).
  - `capec_id`: Primary CAPEC pattern ID (e.g. `"CAPEC-66"`).
  - `capec_name`: Formal name (e.g. `"SQL Injection"`).
  - `attack_technique_ids`: Array of ATT&CK Enterprise technique IDs (e.g. `["T1190"]`).
  - `atlas_technique_ids`: Optional array of MITRE ATLAS technique IDs (e.g. `["AML.T0010"]` for `CWE-502`, `["AML.T0051"]` for `CWE-094`).

### 2.2 In-Memory Rust Models (`src/rules/model.rs`)
```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaxonomyDefinition {
    pub name: String,
    pub version: String,
    pub organization: String,
    pub guid: Option<String>,
    #[serde(rename = "informationUri")]
    pub information_uri: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CweAttackMapping {
    pub cwe_id: String,
    pub capec_id: String,
    pub capec_name: String,
    #[serde(default)]
    pub attack_technique_ids: Vec<String>,
    #[serde(default)]
    pub atlas_technique_ids: Vec<String>,
}
```

### 2.3 Recognized CWE Inventory & Mappings (26 CWEs)
1. `CWE-020`: Improper Input Validation -> CAPEC-153 -> T1190
2. `CWE-022`: Path Traversal -> CAPEC-126 -> T1083, T1005
3. `CWE-078`: OS Command Injection -> CAPEC-88 -> T1059, T1059.004
4. `CWE-079`: Cross-Site Scripting (XSS) -> CAPEC-63 -> T1189, T1059.007
5. `CWE-089`: SQL Injection -> CAPEC-66 -> T1190
6. `CWE-094`: Code Injection -> CAPEC-242 -> T1059 -> ATLAS AML.T0051 (LLM Prompt Injection / Code Execution)
7. `CWE-125`: Out-of-bounds Read -> CAPEC-540 -> T1203
8. `CWE-190`: Integer Overflow -> CAPEC-92 -> T1203
9. `CWE-269`: Improper Privilege Management -> CAPEC-233 -> T1068
10. `CWE-276`: Incorrect Default Permissions -> CAPEC-122 -> T1222
11. `CWE-287`: Improper Authentication -> CAPEC-115 -> T1078, T1110
12. `CWE-306`: Missing Authentication for Critical Function -> CAPEC-115 -> T1190
13. `CWE-327`: Broken or Risky Cryptographic Algorithm -> CAPEC-97 -> T1557
14. `CWE-328`: Reversible One-Way Hash -> CAPEC-97 -> T1110.002
15. `CWE-352`: Cross-Site Request Forgery (CSRF) -> CAPEC-62 -> T1189
16. `CWE-362`: Race Condition -> CAPEC-26 -> T1068
17. `CWE-416`: Use After Free -> CAPEC-100 -> T1203
18. `CWE-434`: Unrestricted File Upload -> CAPEC-650 -> T1190, T1505.003
19. `CWE-476`: NULL Pointer Dereference -> CAPEC-130 -> T1499
20. `CWE-502`: Deserialization of Untrusted Data -> CAPEC-586 -> T1190 -> ATLAS AML.T0010 (ML Model Poisoning & Deserialization)
21. `CWE-601`: Open Redirect -> CAPEC-383 -> T1566.002
22. `CWE-787`: Out-of-bounds Write -> CAPEC-100 -> T1203
23. `CWE-798`: Hardcoded Credentials -> CAPEC-150 -> T1552.001
24. `CWE-862`: Missing Authorization -> CAPEC-180 -> T1068
25. `CWE-863`: Incorrect Authorization -> CAPEC-180 -> T1068
26. `CWE-918`: Server-Side Request Forgery (SSRF) -> CAPEC-664 -> T1190, T1557

---

## 3. SARIF v2.1.0 Strict Taxonomy Specification

### 3.1 Taxonomy Declarations (`run.taxonomies`)
SARIF export will include four taxonomy components in `run.taxonomies`:
1. `index = 0`: `CWE` (Guid: `c0e86b24-42f4-41d3-9821-6b94e019b881`)
2. `index = 1`: `CAPEC` (Guid: `747285a8-c2b6-455b-8d19-4a47bc3c0250`)
3. `index = 2`: `ATT&CK` (Guid: `3d640248-2e06-4b68-b7a4-8ec5e7f12e2e`)
4. `index = 3`: `ATLAS` (Guid: `9b87f431-7e82-411a-b62a-89a1843bcf20`)

### 3.2 Driver Declarations (`run.tool.driver`)
- `supportedTaxonomies`:
  ```json
  [
    { "name": "CWE", "index": 0, "guid": "c0e86b24-42f4-41d3-9821-6b94e019b881" },
    { "name": "CAPEC", "index": 1, "guid": "747285a8-c2b6-455b-8d19-4a47bc3c0250" },
    { "name": "ATT&CK", "index": 2, "guid": "3d640248-2e06-4b68-b7a4-8ec5e7f12e2e" },
    { "name": "ATLAS", "index": 3, "guid": "9b87f431-7e82-411a-b62a-89a1843bcf20" }
  ]
  ```
- `rules`: Includes every rule in the `RuleSet` (both taint sink rules and invariant rules). Each rule defines `relationships` linking to its taxa in CWE, CAPEC, ATT&CK, and ATLAS taxonomies.

### 3.3 Result Taxa (`run.results[].taxa`)
Each finding references its corresponding taxonomy items:
```json
"taxa": [
  { "id": "CWE-089", "toolComponent": { "name": "CWE", "index": 0 } },
  { "id": "CAPEC-66", "toolComponent": { "name": "CAPEC", "index": 1 } },
  { "id": "T1190", "toolComponent": { "name": "ATT&CK", "index": 2 } }
]
```

---

## 4. Reporting & Visual Formats

### 4.1 HTML Dashboard (`src/report/html.rs`)
- Taxa pills on finding cards:
  - CAPEC: Purple badge with direct link to `https://capec.mitre.org/data/definitions/{id}.html`.
  - ATT&CK: Red badge with link to `https://attack.mitre.org/techniques/{id}/`.
  - ATLAS: Cyan badge with link to `https://atlas.mitre.org/techniques/{id}/`.
- MITRE Matrix Table: Add tabs or filters for `Enterprise` vs `ATLAS AI Threat Matrix`.

### 4.2 Multi-Page PDF Generator (`src/report/pdf.rs`)
- Finding Cards: Include inline taxonomy badge pills below the finding title (`[CAPEC-XX] [TXXXX] [AML.TXXXX]`).
- Tier 3 Taxonomy Alignment Table:
  - Remove the 10-item cap (`.take(10)`).
  - Dynamically paginate across multiple pages if necessary.
  - Multi-line cell wrapping for multiple CAPEC patterns and ATT&CK techniques.

### 4.3 Unified Coverage Matrix (`src/report/coverage.rs`)
- Add ATLAS alignment KPI card.
- Include ATLAS techniques column in Markdown and HTML coverage tables.

---

## 5. Verification & Testing Plan

1. **Unit Tests**:
   - `test_all_26_cwes_have_valid_mappings`: Ensures all 26 recognized CWEs resolve to valid CAPEC and ATT&CK entries.
   - `test_sarif_taxonomies_indices_and_relationships`: Verifies `run.taxonomies` index alignment and `result.taxa` consistency.
   - `test_cwe_287_invariant_rule_detection`: Tests unauthenticated route detection.
2. **Schema & End-to-End Tests**:
   - Run `flowscope scan` on multi-language test repos and validate SARIF output against standard JSON schema.
   - Generate HTML, PDF, and Coverage reports and assert zero truncation, valid URL links, and proper badge rendering.

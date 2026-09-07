# Phase 0 Research: CAPEC/ATT&CK Finding Annotation

Resolves technical questions for `specs/002-capec-attack-annotation` before planning and implementation.

---

## 1. SARIF v2.1.0 Taxonomy Model

**Decision**: Use SARIF's native taxonomy mechanism (`run.tool.driver.supportedTaxonomies`, `run.taxonomies`, and `result.taxa`) per SARIF v2.1.0 specification §3.19 and §3.27.

**SARIF Structure**:
1. `run.tool.driver.supportedTaxonomies`: Array of `ToolComponentReference` pointing to `CAPEC` and `ATT&CK`.
2. `run.taxonomies`: Array of `ToolComponent` definitions declaring taxonomy metadata (`name`, `version`, `organization`).
3. `result.taxa`: Array of `ReportingDescriptorReference` containing `{ id, toolComponent: { name } }` for each applicable CAPEC pattern and ATT&CK technique.

**Rationale**: Adheres to Constitution Principle VI (native taxonomy alignment, no proprietary custom fields).

---

## 2. External, Versioned Mapping Data

**Decision**: Store mapping data in `rules/mappings/mitre.json` containing versioned, auditable records linking each CWE to its published CAPEC pattern(s) and ATT&CK technique(s).

**Schema**:
```json
{
  "version": "mitre-capec-3.9-attack-v14",
  "taxonomies": [
    {
      "name": "CAPEC",
      "version": "3.9",
      "organization": "MITRE",
      "guid": "a405527a-8f83-4a1e-8488-ea187c336592"
    },
    {
      "name": "ATT&CK",
      "version": "v14",
      "organization": "MITRE",
      "guid": "443c7b74-2790-4823-95fa-b677114dc89e"
    }
  ],
  "mappings": [
    {
      "cwe_id": "CWE-078",
      "capec_id": "CAPEC-88",
      "capec_name": "OS Command Injection",
      "attack_technique_ids": ["T1059", "T1059.004"]
    },
    ...
  ]
}
```

**Rationale**: Keeps relationship data external and refreshable without requiring engine recompilation (FR-005).

---

## 3. Handling Unmapped CWEs and Edge Cases

**Decision**:
- If a CWE has no published mapping in `mitre.json`, `result.taxa` is `None` (omitted from JSON output). No error is generated.
- If a CWE maps to multiple CAPEC patterns or ATT&CK techniques, all are included in `result.taxa`.

---

## 4. Markdown Report Enrichment

**Decision**: In Markdown reports (`src/report/mod.rs`), if a finding has taxonomy annotations, render an annotation line under the finding heading:
`**MITRE ATT&CK / CAPEC:** CAPEC-88 (OS Command Injection) → T1059, T1059.004`.

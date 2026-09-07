# Contract: SARIF Taxonomy and Taxa Schema

Specifies the exact structure emitted by flowscope for MITRE CAPEC and ATT&CK finding annotations.

---

## 1. Top-Level Taxonomy Declarations

In `run.tool.driver.supportedTaxonomies`:
```json
[
  { "name": "CAPEC" },
  { "name": "ATT&CK" }
]
```

In `run.taxonomies`:
```json
[
  {
    "name": "CAPEC",
    "version": "3.9",
    "organization": "MITRE"
  },
  {
    "name": "ATT&CK",
    "version": "v14",
    "organization": "MITRE"
  }
]
```

---

## 2. Result Taxa Annotations

In `result.taxa` for a finding with CWE ID `CWE-078`:
```json
[
  {
    "id": "CAPEC-88",
    "toolComponent": {
      "name": "CAPEC"
    }
  },
  {
    "id": "T1059",
    "toolComponent": {
      "name": "ATT&CK"
    }
  },
  {
    "id": "T1059.004",
    "toolComponent": {
      "name": "ATT&CK"
    }
  }
]
```

---

## 3. Omission Rule for Unmapped Weaknesses

When a finding is reported for a CWE that has no published MITRE mapping in the active mapping dataset:
- `result.taxa` is completely omitted from the JSON output (`skip_serializing_if = "Vec::is_empty"`).
- No error or warning is logged.

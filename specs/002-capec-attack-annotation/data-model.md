# Data Model: CAPEC/ATT&CK Finding Annotation

Documents the data structures introduced in `specs/002-capec-attack-annotation`.

---

## 1. Mapping Model (`src/rules/model.rs`)

```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttackMappingFile {
    pub version: String,
    pub taxonomies: Vec<TaxonomyDefinition>,
    pub mappings: Vec<CweAttackMapping>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaxonomyDefinition {
    pub name: String,
    pub version: String,
    pub organization: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CweAttackMapping {
    pub cwe_id: String,
    pub capec_id: String,
    pub capec_name: String,
    pub attack_technique_ids: Vec<String>,
}
```

---

## 2. SARIF Model Additions (`src/sarif/model.rs`)

```rust
#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct ToolComponentReference {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct ReportingDescriptorReference {
    pub id: String,
    #[serde(rename = "toolComponent")]
    pub tool_component: ToolComponentReference,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct Taxonomy {
    pub name: String,
    pub version: String,
    pub organization: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
}
```

And in `Driver`:
```rust
#[derive(Debug, Serialize)]
pub struct Driver {
    pub name: String,
    pub version: String,
    pub rules: Vec<ReportingDescriptor>,
    #[serde(rename = "supportedTaxonomies", skip_serializing_if = "Vec::is_empty")]
    pub supported_taxonomies: Vec<ToolComponentReference>,
}
```

And in `Run`:
```rust
#[derive(Debug, Serialize)]
pub struct Run {
    pub tool: Tool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub taxonomies: Vec<Taxonomy>,
    pub results: Vec<SarifResult>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub invocations: Vec<Invocation>,
}
```

And in `SarifResult`:
```rust
#[derive(Debug, Serialize)]
pub struct SarifResult {
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    pub level: String,
    pub message: Message,
    pub locations: Vec<Location>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub taxa: Vec<ReportingDescriptorReference>,
    #[serde(rename = "codeFlows", skip_serializing_if = "Vec::is_empty")]
    pub code_flows: Vec<CodeFlow>,
}
```

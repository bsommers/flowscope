//! Minimal typed SARIF v2.1.0 model (research.md #6, `contracts/cli-interface.md`) — only the
//! subset this feature populates: `tool.driver`, `results[]` with `ruleId`/`message`/
//! `locations`/`codeFlows`, and `invocations[].toolExecutionNotifications` for per-file scan
//! errors (FR-008). A typed model (not loosely-typed `serde_json::json!`) gives the same
//! compile-time exhaustiveness ADR 0002 cites as the reason for choosing Rust at all.

use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct SarifDocument {
    #[serde(rename = "$schema")]
    pub schema: String,
    pub version: String,
    pub runs: Vec<Run>,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct VersionControlDetails {
    #[serde(rename = "repositoryUri")]
    pub repository_uri: String,
    #[serde(rename = "revisionId", skip_serializing_if = "Option::is_none")]
    pub revision_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Run {
    pub tool: Tool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub taxonomies: Vec<Taxonomy>,
    pub results: Vec<SarifResult>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub invocations: Vec<Invocation>,
    #[serde(
        rename = "versionControlProvenance",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub version_control_provenance: Vec<VersionControlDetails>,
}

#[derive(Debug, Serialize)]
pub struct Tool {
    pub driver: Driver,
}

#[derive(Debug, Serialize)]
pub struct Driver {
    pub name: String,
    pub version: String,
    pub rules: Vec<ReportingDescriptor>,
    #[serde(rename = "supportedTaxonomies", skip_serializing_if = "Vec::is_empty")]
    pub supported_taxonomies: Vec<ToolComponentReference>,
}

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
    #[serde(rename = "toolComponent", skip_serializing_if = "Option::is_none")]
    pub tool_component: Option<ToolComponentReference>,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct ReportingDescriptorRelationship {
    pub target: ReportingDescriptorReference,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<String>,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct ReportingDescriptorProperties {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct Taxonomy {
    pub name: String,
    pub version: String,
    pub organization: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct ReportingDescriptor {
    pub id: String,
    pub name: String,
    #[serde(rename = "shortDescription")]
    pub short_description: Message,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relationships: Option<Vec<ReportingDescriptorRelationship>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<ReportingDescriptorProperties>,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct Message {
    pub text: String,
}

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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Serialize, Clone)]
pub struct Location {
    #[serde(rename = "physicalLocation")]
    pub physical_location: PhysicalLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<Message>,
}

#[derive(Debug, Serialize, Clone)]
pub struct PhysicalLocation {
    #[serde(rename = "artifactLocation")]
    pub artifact_location: ArtifactLocation,
    pub region: Region,
}

#[derive(Debug, Serialize, Clone)]
pub struct ArtifactLocation {
    pub uri: String,
}

#[derive(Debug, Serialize, Clone)]
pub struct Region {
    #[serde(rename = "startLine")]
    pub start_line: usize,
}

#[derive(Debug, Serialize)]
pub struct CodeFlow {
    #[serde(rename = "threadFlows")]
    pub thread_flows: Vec<ThreadFlow>,
}

#[derive(Debug, Serialize)]
pub struct ThreadFlow {
    pub locations: Vec<ThreadFlowLocation>,
}

#[derive(Debug, Serialize)]
pub struct ThreadFlowLocation {
    pub location: Location,
}

#[derive(Debug, Serialize)]
pub struct Invocation {
    #[serde(rename = "executionSuccessful")]
    pub execution_successful: bool,
    #[serde(
        rename = "toolExecutionNotifications",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub tool_execution_notifications: Vec<Notification>,
}

#[derive(Debug, Serialize)]
pub struct Notification {
    /// Phase 2 (`contracts/coverage-gap-output.md`): a fixed, documented id
    /// (`"flowscope/coverage-gap"`) so tooling can distinguish a coverage gap from Phase 1's
    /// existing per-file parse-error notification without string-matching `message.text`.
    /// `None` (omitted) for Phase 1's own notifications, unchanged.
    #[serde(rename = "descriptor", skip_serializing_if = "Option::is_none")]
    pub descriptor: Option<NotificationDescriptor>,
    pub level: String,
    pub message: Message,
    pub locations: Vec<Location>,
}

#[derive(Debug, Serialize)]
pub struct NotificationDescriptor {
    pub id: String,
}

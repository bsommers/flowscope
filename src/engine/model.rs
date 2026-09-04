//! `Finding`, `ScanRun`, and `ScanError` (data-model.md).

use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct CodeFlowStep {
    pub line: usize,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub cwe_id: String,
    pub message: String,
    pub file: PathBuf,
    pub function: String,
    /// The complete, ordered source-to-sink path (FR-006). Always has at least two entries —
    /// enforced by construction in `engine::propagate`, not checked after the fact.
    pub code_flow: Vec<CodeFlowStep>,
    pub level: &'static str,
}

#[derive(Debug, Clone)]
pub struct ScanError {
    pub file: PathBuf,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
pub struct ScanRun {
    pub findings: Vec<Finding>,
    pub errors: Vec<ScanError>,
    pub tool_version: String,
}

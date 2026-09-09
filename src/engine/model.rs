//! `Finding`, `ScanRun`, `ScanError` (data-model.md), and Phase 2's `FunctionSummary`/`CallSite`/
//! `CoverageGapFinding` (`specs/004-intrafile-function-summaries/data-model.md`).

use std::collections::HashMap;
use std::path::PathBuf;

/// The materialized-path-step type is an `ir`-layer concept (the materialized form of a `Dfg`
/// path) — see `crate::ir::dfg::CodeFlowStep`'s own doc comment.
pub use crate::ir::dfg::CodeFlowStep;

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

/// A distinct result type reported when the scanner cannot complete cross-function analysis for
/// a function within its complexity bounds (FR-006; `data-model.md`'s `Coverage-Gap Finding`).
/// Never a `Finding` — a coverage gap is not a vulnerability, and conflating the two would
/// corrupt precision/recall scoring (research.md #7).
#[derive(Debug, Clone)]
pub struct CoverageGapFinding {
    pub function: String,
    pub file: PathBuf,
    pub reason: String,
    /// The affected function's definition line (`contracts/coverage-gap-output.md`).
    pub line: usize,
}

/// Remote Git repository provenance metadata (Phase 18, Spec 018).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GitProvenance {
    pub repository_url: String,
    pub revision_id: Option<String>,
    pub branch: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ScanRun {
    pub findings: Vec<Finding>,
    pub errors: Vec<ScanError>,
    /// Phase 2 (FR-006; `data-model.md`).
    pub coverage_gaps: Vec<CoverageGapFinding>,
    pub tool_version: String,
    /// Remote git repository provenance metadata (Phase 18).
    pub git_provenance: Option<GitProvenance>,
}

/// A per-function, per-CWE, reusable record of how that function propagates taint
/// (`specs/004-intrafile-function-summaries/data-model.md`). Computed once via
/// `engine::summary`'s SCC/fixed-point composition and composed at every call site rather than
/// re-derived per caller.
///
/// `param_sink_paths`/`param_return_path` double as both the boolean fact
/// (`data-model.md`'s `param_reaches_sink`/`param_reaches_return`: non-empty means `true`) and
/// the path template used to splice a cross-function `Finding.code_flow` (research.md #5) — kept
/// as one structure rather than two, since a path template only ever exists when its
/// corresponding fact is `true`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FunctionSummary {
    pub function_name: String,
    /// The file that defines this function (Phase 3, `specs/005-cross-file-interprocedural-taint`,
    /// data-model.md) — also carried implicitly by `SummaryTable`'s key, but kept on the struct
    /// itself so cache serialization (`engine::cache`) doesn't need the key threaded separately.
    pub file: PathBuf,
    pub cwe_id: String,
    /// Per parameter: one path per distinct sink it reaches when only that parameter is
    /// tainted (a function may reach more than one sink from the same parameter, e.g. `pkg
    /// one_taint_two_sinks.py`'s Phase 1 fixture) — empty means the parameter never reaches a
    /// sink for this CWE.
    pub param_sink_paths: HashMap<String, Vec<Vec<CodeFlowStep>>>,
    /// Per parameter: the path from that parameter to the function's return value, if tainting
    /// only that parameter causes the return value to be tainted. Absent/empty means it doesn't.
    pub param_return_path: HashMap<String, Vec<CodeFlowStep>>,
    /// The content-hash key (research.md #6) this summary was computed under.
    pub cache_key: String,
}

impl FunctionSummary {
    pub fn reaches_return(&self, parameter: &str) -> bool {
        self.param_return_path.contains_key(parameter)
    }
}

/// The point in a caller where a same-file function is invoked
/// (`specs/004-intrafile-function-summaries/data-model.md`) — links the caller's actual
/// arguments to the callee's `FunctionSummary` so taint can be composed across the boundary.
/// Lightweight and transient: constructed at the point of evaluation, not persisted.
#[derive(Debug, Clone)]
pub struct CallSite {
    pub caller_function: String,
    pub callee_function: String,
    pub line: usize,
}

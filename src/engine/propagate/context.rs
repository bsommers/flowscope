//! Core context and index types for interprocedural taint propagation (`MOD-01`).

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use petgraph::graph::NodeIndex;

use crate::contracts::ApiContract;
use crate::ir::dfg::Dfg;
use crate::ir::{DecoratorIr, FunctionIr, RouteInfo, SourceFile};
use crate::rules::RuleSet;

use super::super::model::{CodeFlowStep, Finding, FunctionSummary};
use super::super::naming::{ClassHierarchyIndex, NamingEnvironment};

/// Canonical alias for a parsed source file IR (`SourceFile`).
pub type FileIr = SourceFile;

/// Every scanned function's `FunctionSummary`, keyed by `(defining file, function name, CWE id)`.
pub type SummaryTable = HashMap<(PathBuf, String, String), FunctionSummary>;

/// `(Defining file, function name) -> parsed FunctionIr`, used to resolve a call target and
/// read the callee's parameter names for interprocedural summary composition.
pub type FunctionIndex<'a> = HashMap<(PathBuf, String), &'a FunctionIr>;

/// Per receiver field: the path ending at the assignment that mutates it (Phase 23, design spec
/// 3.2) — `analyze_for_cwe`'s fourth return value, and `FunctionSummary::field_mutation_paths`'s
/// own type.
pub type FieldMutationPaths = HashMap<String, Vec<CodeFlowStep>>;

/// File -> every class that file defines at least one method for (Phase 23, design spec 3.2).
pub type ClassIndex = HashMap<PathBuf, BTreeSet<String>>;

/// File -> declared class/struct name -> its own field schema, as `(field_name,
/// declared_field_type)` pairs (Phase 23, Task 5, design spec 3.5 "DTO / Dataclass Recursive
/// Unpacking").
pub type ClassFieldSchema = HashMap<String, Vec<(String, Option<String>)>>;
pub type ClassSchemaIndex = HashMap<PathBuf, ClassFieldSchema>;

/// Whole-scan call graph mapping `(caller_file, caller_func)` to resolved `(callee_file, callee_func)` edges.
pub type CallGraph = HashMap<(PathBuf, String), Vec<(PathBuf, String)>>;

/// File -> exported symbol names for cross-module import resolution.
pub type ModuleExportMap = HashMap<PathBuf, Vec<String>>;

/// `(File, function name) -> RouteInfo` for framework route handlers.
pub type RouteIndex = HashMap<(PathBuf, String), RouteInfo>;

/// `(File, function name) -> Vec<DecoratorIr>` for decorated functions/handlers.
pub type DecoratorRegistry = HashMap<(PathBuf, String), Vec<DecoratorIr>>;

/// Cohesive interprocedural scan context (`MOD-01`) bundling the rule set and all optional
/// whole-program indices so engine passes do not thread 11 positional arguments.
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub struct WorldIndex<'a> {
    pub rules: &'a RuleSet,
    pub function_index: Option<&'a FunctionIndex<'a>>,
    pub summaries: Option<&'a SummaryTable>,
    pub call_graph: Option<&'a CallGraph>,
    pub naming: Option<&'a NamingEnvironment>,
    pub contracts: Option<&'a [ApiContract]>,
    pub class_hierarchy: Option<&'a ClassHierarchyIndex>,
    pub class_index: Option<&'a ClassIndex>,
    pub class_schemas: Option<&'a ClassSchemaIndex>,
    pub export_map: Option<&'a ModuleExportMap>,
    pub route_index: Option<&'a RouteIndex>,
    pub decorators: Option<&'a DecoratorRegistry>,
}

/// Alias for [`WorldIndex`] (`MOD-01`).
#[allow(dead_code)]
pub type AnalysisContext<'a> = WorldIndex<'a>;

#[allow(dead_code)]
impl<'a> WorldIndex<'a> {
    /// Creates a minimal `WorldIndex` with only `rules` populated and all interprocedural
    /// indices set to `None` (standalone intraprocedural mode).
    pub fn new(rules: &'a RuleSet) -> Self {
        Self {
            rules,
            function_index: None,
            summaries: None,
            call_graph: None,
            naming: None,
            contracts: None,
            class_hierarchy: None,
            class_index: None,
            class_schemas: None,
            export_map: None,
            route_index: None,
            decorators: None,
        }
    }

    pub fn with_function_index(mut self, function_index: &'a FunctionIndex<'a>) -> Self {
        self.function_index = Some(function_index);
        self
    }

    pub fn with_summaries(mut self, summaries: &'a SummaryTable) -> Self {
        self.summaries = Some(summaries);
        self
    }

    pub fn with_call_graph(mut self, call_graph: &'a CallGraph) -> Self {
        self.call_graph = Some(call_graph);
        self
    }

    pub fn with_naming(mut self, naming: &'a NamingEnvironment) -> Self {
        self.naming = Some(naming);
        self
    }

    pub fn with_contracts(mut self, contracts: Option<&'a [ApiContract]>) -> Self {
        self.contracts = contracts;
        self
    }

    pub fn with_class_hierarchy(mut self, class_hierarchy: &'a ClassHierarchyIndex) -> Self {
        self.class_hierarchy = Some(class_hierarchy);
        self
    }

    pub fn with_class_index(mut self, class_index: &'a ClassIndex) -> Self {
        self.class_index = Some(class_index);
        self
    }

    pub fn with_class_schemas(mut self, class_schemas: &'a ClassSchemaIndex) -> Self {
        self.class_schemas = Some(class_schemas);
        self
    }

    pub fn with_export_map(mut self, export_map: &'a ModuleExportMap) -> Self {
        self.export_map = Some(export_map);
        self
    }

    pub fn with_route_index(mut self, route_index: &'a RouteIndex) -> Self {
        self.route_index = Some(route_index);
        self
    }

    pub fn with_decorators(mut self, decorators: &'a DecoratorRegistry) -> Self {
        self.decorators = Some(decorators);
        self
    }
}

/// One sink hit found while walking a function, with the set of that function's *own*
/// parameters whose taint contributed to it — used by `engine::summary` to build a
/// `FunctionSummary`'s `param_sink_paths` (research.md #4).
#[derive(Debug, Clone)]
pub struct SinkHit {
    pub params: BTreeSet<String>,
    pub path: Vec<CodeFlowStep>,
}

/// One "this function's return value is tainted" fact, with the contributing parameters —
/// used to build a `FunctionSummary`'s `param_return_path` (research.md #4-5). Independent of
/// CWE-079's specific "return value is the sink" rule pattern; needed generically so any CWE's
/// summary can tell a caller whether a callee's return value is tainted.
#[derive(Debug, Clone)]
pub struct ReturnHit {
    pub params: BTreeSet<String>,
    pub path: Vec<CodeFlowStep>,
}

/// A tainted value's DFG node (for path reconstruction) plus the set of this function's own
/// parameters that contributed to it (research.md #4) — generalizes Phase 1's bare `NodeIndex`
/// so one walk can populate an entire `FunctionSummary` row instead of one walk per parameter.
#[derive(Debug, Clone)]
pub(super) struct TaintValue {
    pub(super) node: NodeIndex,
    pub(super) params: BTreeSet<String>,
}

pub(super) type Tainted = HashMap<String, TaintValue>;

/// One receiver (class-instance) local variable's tracked field taint, within the one function
/// currently being walked (Phase 23, design spec 3.2).
pub(super) struct ReceiverState {
    pub(super) candidate_classes: Vec<String>,
    pub(super) fields: Tainted,
}

/// Threaded through the recursive walk so helper functions share access to the DFG, findings
/// accumulator, receiver state, and `WorldIndex`.
pub(super) struct Ctx<'a> {
    pub(super) dfg: &'a mut Dfg,
    pub(super) world: &'a WorldIndex<'a>,
    pub(super) cwe_id: &'a str,
    pub(super) file: &'a Path,
    pub(super) func_name: &'a str,
    pub(super) findings: &'a mut Vec<Finding>,
    pub(super) hits: &'a mut Vec<SinkHit>,
    pub(super) return_hits: &'a mut Vec<ReturnHit>,
    pub(super) known_classes: Option<&'a BTreeSet<String>>,
    pub(super) receiver_state: HashMap<String, ReceiverState>,
}

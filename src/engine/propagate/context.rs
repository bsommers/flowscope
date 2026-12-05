//! Core context and index types for interprocedural taint propagation (`MOD-01`).

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use petgraph::graph::NodeIndex;

use crate::contracts::ApiContract;
use crate::ir::dfg::Dfg;
use crate::ir::{Expr, FunctionIr, SourceFile, Stmt, Visibility};
use crate::rules::model::DetectionRule;
use crate::rules::{Kind, Pattern, RuleIndex, RuleSet};

/// Controls how taint sources are seeded for function parameters (`MODEL-01..02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SourceMode {
    /// Default: only modeled framework request/route sources and CLI entrypoints seed taint.
    #[default]
    Framework,
    /// Opt-in (`--source-mode all-params`): treats every function parameter as a potential
    /// untrusted source (useful for standalone library audits and legacy bare-parameter corpora).
    AllParams,
}

use super::super::model::{CodeFlowStep, Finding, FunctionSummary};
use super::super::naming::{ClassHierarchyIndex, NamingEnvironment};

/// Canonical alias for a parsed source file IR (`SourceFile`).
pub type FileIr = SourceFile;

/// Every scanned function's `FunctionSummary`, keyed by `(defining file, function name, CWE id)`.
pub type SummaryTable = HashMap<(PathBuf, String, String), FunctionSummary>;

/// A closure's parameters and body, as captured in `Ctx::local_closures` (Phase 6, FRONT-03..05).
pub(super) type ClosureDef = (Vec<String>, Vec<Stmt>);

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

/// Precomputed bare-name lookup tables built once per scan so cross-file fallback lookups for
/// classes, DTO schemas, and CHA interface implementers are O(1) hash lookups instead of
/// iterating over every file's index per typed parameter, per function, per CWE.
#[derive(Debug, Default, Clone)]
pub struct BareClassIndex {
    /// `bare_class_name -> sorted defining files`
    pub class_files: HashMap<String, Vec<PathBuf>>,
    /// `bare_class_name -> sorted defining files`
    pub schema_files: HashMap<String, Vec<PathBuf>>,
    /// `bare_type_name -> union of implementing concrete types across all scanned files`
    pub hierarchy_impls: HashMap<String, BTreeSet<String>>,
}

impl BareClassIndex {
    /// Builds all three bare-name lookup maps once per scan from `class_index`,
    /// `class_hierarchy`, and `class_schemas`.
    pub fn build(
        class_index: &ClassIndex,
        class_hierarchy: &ClassHierarchyIndex,
        class_schemas: &ClassSchemaIndex,
    ) -> Self {
        let mut class_files: HashMap<String, Vec<PathBuf>> = HashMap::new();
        for (file, classes) in class_index {
            for cls in classes {
                class_files.entry(cls.clone()).or_default().push(file.clone());
            }
        }
        for files in class_files.values_mut() {
            files.sort();
        }

        let mut schema_files: HashMap<String, Vec<PathBuf>> = HashMap::new();
        for (file, schemas) in class_schemas {
            for cls in schemas.keys() {
                schema_files
                    .entry(cls.clone())
                    .or_default()
                    .push(file.clone());
            }
        }
        for files in schema_files.values_mut() {
            files.sort();
        }

        let mut hierarchy_impls: HashMap<String, BTreeSet<String>> = HashMap::new();
        for per_file in class_hierarchy.values() {
            for (ty, cands) in per_file {
                hierarchy_impls
                    .entry(ty.clone())
                    .or_default()
                    .extend(cands.iter().cloned());
            }
        }

        Self {
            class_files,
            schema_files,
            hierarchy_impls,
        }
    }
}

/// Cohesive interprocedural scan context (`MOD-01`) bundling the rule set and all optional
/// whole-program indices so engine passes do not thread positional arguments.
#[derive(Clone, Copy)]
pub struct WorldIndex<'a> {
    pub rules: &'a RuleSet,
    pub rule_index: Option<&'a RuleIndex>,
    pub function_index: Option<&'a FunctionIndex<'a>>,
    pub summaries: Option<&'a SummaryTable>,
    pub naming: Option<&'a NamingEnvironment>,
    pub contracts: Option<&'a [ApiContract]>,
    pub class_hierarchy: Option<&'a ClassHierarchyIndex>,
    pub class_index: Option<&'a ClassIndex>,
    pub class_schemas: Option<&'a ClassSchemaIndex>,
    pub bare_index: Option<&'a BareClassIndex>,
    pub source_mode: SourceMode,
}

/// Alias for [`WorldIndex`] (`MOD-01`).
#[allow(dead_code)]
pub type AnalysisContext<'a> = WorldIndex<'a>;

impl<'a> WorldIndex<'a> {
    /// Creates a minimal `WorldIndex` with only `rules` populated and all interprocedural
    /// indices set to `None` (standalone intraprocedural mode).
    pub fn new(rules: &'a RuleSet) -> Self {
        Self {
            rules,
            rule_index: None,
            function_index: None,
            summaries: None,
            naming: None,
            contracts: None,
            class_hierarchy: None,
            class_index: None,
            class_schemas: None,
            bare_index: None,
            source_mode: SourceMode::default(),
        }
    }

    pub fn with_rule_index(mut self, rule_index: &'a RuleIndex) -> Self {
        self.rule_index = Some(rule_index);
        self
    }

    pub fn source_is_any_parameter(&self, cwe_id: &str) -> bool {
        if let Some(idx) = self.rule_index {
            return idx.bucket(cwe_id).is_some_and(|b| b.source_is_any_param);
        }
        self.rules
            .for_kind(cwe_id, Kind::Source)
            .any(|r| matches!(&r.pattern, Pattern::Parameter { parameter } if parameter == "any"))
    }

    pub fn sink_is_return_value(&self, cwe_id: &str) -> bool {
        if let Some(idx) = self.rule_index {
            return idx.bucket(cwe_id).is_some_and(|b| b.sink_is_return_value);
        }
        self.rules.sinks().any(|r| {
            r.cwe_id == cwe_id && matches!(r.pattern, Pattern::ReturnValue { return_value: true })
        })
    }

    pub fn sink_is_list_repetition(&self, cwe_id: &str) -> bool {
        if let Some(idx) = self.rule_index {
            return idx
                .bucket(cwe_id)
                .is_some_and(|b| b.sink_is_list_repetition);
        }
        self.rules.sinks().any(|r| {
            r.cwe_id == cwe_id
                && matches!(
                    r.pattern,
                    Pattern::ListRepetition {
                        list_repetition: true
                    }
                )
        })
    }

    pub fn find_sink(
        &self,
        cwe_id: &str,
        mut pred: impl FnMut(&DetectionRule) -> bool,
    ) -> Option<&DetectionRule> {
        if let Some(idx) = self.rule_index {
            let bucket = idx.bucket(cwe_id)?;
            for &i in &bucket.sinks {
                let r = &self.rules.rules[i];
                if pred(r) {
                    return Some(r);
                }
            }
            return None;
        }
        self.rules
            .sinks()
            .find(|r| r.cwe_id == cwe_id && pred(r))
    }

    pub fn any_sanitizer(&self, cwe_id: &str, mut pred: impl FnMut(&DetectionRule) -> bool) -> bool {
        if let Some(idx) = self.rule_index {
            let Some(bucket) = idx.bucket(cwe_id) else {
                return false;
            };
            return bucket.sanitizers.iter().any(|&i| pred(&self.rules.rules[i]));
        }
        self.rules.sanitizers_for(cwe_id).any(pred)
    }

    pub fn any_source(&self, cwe_id: &str, mut pred: impl FnMut(&DetectionRule) -> bool) -> bool {
        if let Some(idx) = self.rule_index {
            let Some(bucket) = idx.bucket(cwe_id) else {
                return false;
            };
            return bucket.sources.iter().any(|&i| pred(&self.rules.rules[i]));
        }
        self.rules.for_kind(cwe_id, Kind::Source).any(pred)
    }

    pub fn for_each_source(&self, cwe_id: &str, mut f: impl FnMut(&DetectionRule)) {
        if let Some(idx) = self.rule_index {
            if let Some(bucket) = idx.bucket(cwe_id) {
                for &i in &bucket.sources {
                    f(&self.rules.rules[i]);
                }
            }
            return;
        }
        for r in self.rules.for_kind(cwe_id, Kind::Source) {
            f(r);
        }
    }

    pub fn with_source_mode(mut self, source_mode: SourceMode) -> Self {
        self.source_mode = source_mode;
        self
    }

    pub fn with_function_index(mut self, function_index: &'a FunctionIndex<'a>) -> Self {
        self.function_index = Some(function_index);
        self
    }

    pub fn with_summaries(mut self, summaries: &'a SummaryTable) -> Self {
        self.summaries = Some(summaries);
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

    pub fn with_bare_index(mut self, bare_index: &'a BareClassIndex) -> Self {
        self.bare_index = Some(bare_index);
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
    pub(super) func_visibility: Visibility,
    pub(super) is_route_handler: bool,
    pub(super) findings: &'a mut Vec<Finding>,
    pub(super) hits: &'a mut Vec<SinkHit>,
    pub(super) return_hits: &'a mut Vec<ReturnHit>,
    pub(super) known_classes: Option<&'a BTreeSet<String>>,
    pub(super) receiver_state: HashMap<String, ReceiverState>,
    pub(super) var_types: HashMap<String, String>,
    /// Every lambda/arrow-function/closure/func-literal (`Expr::Lambda`) bound to a plain name
    /// within the function currently being walked (Phase 6, FRONT-03..05) — name -> (its
    /// params, its body). Populated when `Stmt::Assign`'s value is `Expr::Lambda`; consulted by
    /// `eval_taint`'s `Expr::Call` handling so a later call to that name walks the closure's own
    /// body (with the call's arguments bound to its params) instead of falling through to the
    /// generic conservative call default. Temporarily overridden (save/restore) when a call
    /// passes another closure as an argument, so a higher-order function's own body can resolve
    /// a call through its own callback parameter.
    pub(super) local_closures: HashMap<String, ClosureDef>,
    /// Current nesting depth of `invoke_closure` calls (Phase 6, FRONT-03..05) — a (possibly
    /// mutually, through several named closures) *recursive* closure, e.g. `const fact = n =>
    /// n <= 1 ? 1 : n * fact(n - 1);`, would otherwise invoke itself without bound every time
    /// `eval_taint` resolves the self-call through `local_closures` (which is never cleared
    /// mid-invocation, unlike a real call stack), overflowing the native stack. Checked against
    /// `MAX_CLOSURE_INVOKE_DEPTH` at the top of `invoke_closure`, the same depth-cap-plus-bail
    /// idiom `engine::propagate::schema`'s DTO-unpacking recursion already uses.
    pub(super) closure_invoke_depth: usize,
    /// Every list/array variable's element expressions as of its last plain-literal assignment
    /// (Phase 6, FRONT-03) — e.g. `parts = ["ping", "-c", "1", host]` records `parts ->
    /// [Literal("ping"), ..., Name("host")]`. Deliberately *not* the same as marking `parts`
    /// itself tainted in `Tainted` (`engine::propagate`'s module doc: a list/tuple literal used
    /// directly as a sink argument must stay untainted as a whole, e.g.
    /// `subprocess.run([...], shell=False)`) — this side table exists only so `str.join(parts)`
    /// (which genuinely flattens every element into one string) can still recover per-element
    /// taint for a *named* list, the same way it already can for an inline literal passed
    /// directly to `.join(...)`.
    pub(super) known_collections: HashMap<String, Vec<Expr>>,
}

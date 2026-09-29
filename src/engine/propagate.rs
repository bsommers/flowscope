//! The generic intraprocedural taint-propagation engine (FR-001-FR-003, FR-007, FR-010), extended
//! in Phase 2 (`specs/004-intrafile-function-summaries`) with same-file interprocedural
//! composition (research.md #1-2, #4-5).
//!
//! Design decisions grounded directly in `bsommers/synth`'s actual Python fixtures (verified
//! per research.md #2's own caveat, not assumed from the CWE definitions alone):
//!
//! - **Sources are function parameters, not named API calls** (BETTER_SCANNER.md #5.3's own
//!   framing: "given tainted parameter X..."). The corpus never calls `input()`/reads a
//!   request object; every vulnerable sample's taint originates at a bare parameter.
//! - **A `list`/`tuple` literal never propagates taint as a unit**, regardless of whether one
//!   of its elements is tainted (`ir::Expr::Collection`). This is exactly what distinguishes
//!   `subprocess.run(["ping", "-c", "1", host], shell=False)` (safe: a fixed argument list)
//!   from `subprocess.run(f"ping -c 1 {host}", shell=True)` (vulnerable: a shell-string built
//!   by concatenation) — BETTER_SCANNER.md #5.2's own worked example.
//! - **A guard clause (`if <cond>: raise`/`return`, no `else`) clears taint** from every name
//!   referenced in `<cond>`, for the code that follows. This is deliberately a *generic*
//!   engine mechanism, not a per-CWE "sanitizer" rule, because most of the corpus's negative
//!   samples (CWE-020, CWE-022, CWE-434, CWE-918) validate via an inline bounds/allowlist
//!   check-and-raise, not a call to a dedicated sanitizing function.
//! - Taint is cleared, not merely flagged, when a guard or reassignment removes it — so a
//!   *later*, unrelated re-taint of the same variable is tracked as a fresh, unsanitized taint
//!   instance (spec.md's re-taint edge case), not silently suppressed by the earlier guard.
//!
//! **Phase 2 extension (research.md #1-2)**: when a call resolves by name to a same-file
//! function *and* that function's `FunctionSummary` is available (composition mode — both are
//! `None` in Phase 1's original standalone mode, preserving FR-008 exactly), the previous
//! conservative "any unmatched call preserves taint from its arguments" default is *replaced*,
//! for that call only, with a precise lookup into the callee's summary — this is what fixes the
//! false positive the old default caused whenever a same-file helper actually sanitized its
//! input (FR-003), and what lets a finding's path descend into the callee's real sink line
//! (FR-009) instead of stopping at an opaque call step. A call that doesn't resolve to a
//! same-file function (external/stdlib, or same-file but lacking a summary due to a coverage
//! gap) still falls through to the original, unchanged conservative default.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use petgraph::graph::NodeIndex;

use crate::contracts::ApiContract;
use crate::ir::dfg::Dfg;
use crate::ir::{Binding, CallTarget, Expr, FStringPart, FunctionIr, SourceFile, Stmt};
use crate::rules::{Kind, Pattern, RuleSet, loader::IN_SCOPE_CWES};

use super::model::{CallSite, CodeFlowStep, FunctionSummary};
use super::naming::{self, ClassHierarchyIndex, NamingEnvironment};
use super::services;
use super::tasks;

pub use super::model::Finding;

/// Every scanned function's `FunctionSummary`, keyed by (defining file, function name, CWE id) —
/// Phase 2's composition input (research.md #3), re-keyed in Phase 3
/// (`specs/005-cross-file-interprocedural-taint`, research.md #4) to include the defining file so
/// two different files' same-named functions never collide. `None` throughout Phase 1's original
/// call paths.
pub type SummaryTable = HashMap<(PathBuf, String, String), FunctionSummary>;
/// (Defining file, function name) -> its parsed `FunctionIr`, used to resolve a call target and
/// read the callee's parameter names for composition (research.md #1-2; re-keyed in Phase 3,
/// research.md #4).
pub type FunctionIndex<'a> = HashMap<(PathBuf, String), &'a FunctionIr>;
/// Per receiver field: the path ending at the assignment that mutates it (Phase 23, design spec
/// 3.2) — `analyze_for_cwe`'s fourth return value, and `FunctionSummary::field_mutation_paths`'s
/// own type; aliased so both signatures stay readable.
type FieldMutationPaths = HashMap<String, Vec<CodeFlowStep>>;
/// File -> every class that file defines at least one method for (Phase 23, design spec 3.2) —
/// `analyze_for_cwe`'s "is `ClassName` actually a class in this file" check
/// (`bind_constructor_call`'s trigger). Built once per whole scan (`build_class_index`) from the
/// same `FunctionIndex` every other composition step already has, rather than re-scanned per
/// function analyzed — `FunctionIndex` spans every scanned file, so a per-function linear scan
/// over it costs O(total scanned functions) *per function analyzed*, which review flagged as a
/// latent perf risk against the plan's binding `<25ms` full-scan budget on a larger codebase.
pub type ClassIndex = HashMap<PathBuf, BTreeSet<String>>;

/// Builds `ClassIndex` from `function_index` — call once per whole scan (mirroring
/// `FunctionIndex` itself, which every caller here already builds once and reuses across every
/// function analyzed), not once per function.
pub fn build_class_index(function_index: &FunctionIndex) -> ClassIndex {
    let mut out: ClassIndex = HashMap::new();
    for ((file, _), fir) in function_index {
        if let Some(class_name) = &fir.class_name {
            out.entry(file.clone())
                .or_default()
                .insert(class_name.clone());
        }
    }
    out
}

/// File -> declared class/struct name -> its own field schema, as `(field_name,
/// declared_field_type)` pairs (Phase 23, Task 5, design spec 3.5 "DTO / Dataclass Recursive
/// Unpacking"). `declared_field_type` is `None` when the field's type isn't known (a
/// constructor-assigned field with no class-body annotation) — such a field still seeds as a
/// pseudo-source leaf, it just can't itself be recursively unpacked further (its type isn't
/// known to check against this same map).
pub type ClassFieldSchema = HashMap<String, Vec<(String, Option<String>)>>;
pub type ClassSchemaIndex = HashMap<PathBuf, ClassFieldSchema>;

/// Builds `ClassSchemaIndex` once per whole scan (mirroring `build_class_index`/
/// `naming::build_class_hierarchy_index`'s own once-per-scan rationale), from two sources per
/// file:
/// - **Declared** (Python dataclass/Pydantic-model/plain-typed-class annotated class-body
///   fields; Go struct fields): a direct read of `SourceFile::class_schemas`, which the
///   frontend already resolved this file's own syntax for.
/// - **Constructor-assigned** (a plain class/DTO whose fields are set via `self.field = value`
///   in `__init__`/`constructor`, never class-body-annotated): found by reusing
///   `collect_receiver_field_names` on that method's own already-parsed body — the exact same
///   helper a receiver-field pseudo source is already discovered with elsewhere in this module
///   — rather than re-implementing a second constructor-body walk.
pub fn build_class_schema_index(files: &[SourceFile]) -> ClassSchemaIndex {
    let mut out: ClassSchemaIndex = HashMap::new();
    for f in files {
        let mut per_file: ClassFieldSchema = HashMap::new();
        for schema in &f.class_schemas {
            let entry = per_file.entry(schema.class_name.clone()).or_default();
            for field in &schema.fields {
                entry.push((field.name.clone(), field.type_name.clone()));
            }
        }
        for func in &f.functions {
            if let Some(class_name) = &func.class_name
                && (func.name == "__init__" || func.name == "constructor")
            {
                let mut dotted_names = BTreeSet::new();
                collect_receiver_field_names(
                    &func.body,
                    func.receiver_var.as_deref(),
                    &mut dotted_names,
                );
                let entry = per_file.entry(class_name.clone()).or_default();
                let already_known: BTreeSet<String> =
                    entry.iter().map(|(name, _)| name.clone()).collect();
                for dotted in dotted_names {
                    if let Some(field) = receiver_field_name(&dotted, func.receiver_var.as_deref())
                        && !already_known.contains(field)
                    {
                        entry.push((field.to_string(), None));
                    }
                }
            }
        }
        if !per_file.is_empty() {
            out.insert(f.path.clone(), per_file);
        }
    }
    out
}

/// A DTO-typed parameter's own schema can only be recursively unpacked this many levels deep
/// (Phase 23, Task 5) — a generous bound for any real-world nested-DTO shape, while still
/// guaranteeing termination regardless of the depth-based `visited` guard below (belt-and-braces:
/// the binding constraint is the plan's own "recursive type annotation inspection... bounded"
/// requirement).
const MAX_DTO_UNPACK_DEPTH: usize = 8;

/// Recursively collects `"<prefix>.<field>"` (and, for a field whose own declared type also
/// names a known local class in `schema`, `"<prefix>.<field>.<nested_field>"` and deeper) into
/// `out` — the DTO analog of Task 2's `collect_receiver_field_names` pseudo-source seeding, one
/// level up (a *parameter's* nested schema, not a receiver's own fields). `visited` guards a
/// self-referential or mutually-recursive type (`class_name` is only ever expanded once per
/// top-level call) so a cyclic DTO shape can't recurse forever; `MAX_DTO_UNPACK_DEPTH` is a
/// second, independent bound for the same purpose.
fn collect_dto_field_names(
    class_name: &str,
    schema: &ClassFieldSchema,
    visited: &mut BTreeSet<String>,
    prefix: &str,
    depth: usize,
    out: &mut BTreeSet<String>,
) {
    if depth > MAX_DTO_UNPACK_DEPTH || !visited.insert(class_name.to_string()) {
        return;
    }
    let Some(fields) = schema.get(class_name) else {
        return;
    };
    for (field_name, field_type) in fields {
        let full = format!("{prefix}.{field_name}");
        out.insert(full.clone());
        if let Some(ty) = field_type
            && schema.contains_key(ty)
        {
            collect_dto_field_names(ty, schema, visited, &full, depth + 1, out);
        }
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
struct TaintValue {
    node: NodeIndex,
    params: BTreeSet<String>,
}

type Tainted = HashMap<String, TaintValue>;

/// Analyzes `func` as its own standalone entry point (every parameter a source) against every
/// in-scope CWE. `function_index`/`summaries`/`naming_env` all `None` reproduces Phase 1's
/// original behavior byte-for-byte (FR-008); when supplied, a call resolves through the naming
/// environment first (Phase 3, `specs/005-cross-file-interprocedural-taint`, research.md #1-3),
/// then a same-file lookup by bare name (Phase 2), composed via the callee's `FunctionSummary`
/// instead of the conservative default — producing precise cross-function/cross-file findings
/// (FR-001/002/003/009).
#[allow(clippy::too_many_arguments)]
pub fn analyze_function_composed(
    file: &Path,
    func: &FunctionIr,
    rules: &RuleSet,
    function_index: Option<&FunctionIndex>,
    summaries: Option<&SummaryTable>,
    naming_env: Option<&NamingEnvironment>,
    contracts: Option<&[ApiContract]>,
    class_index: Option<&ClassIndex>,
    class_hierarchy: Option<&ClassHierarchyIndex>,
    class_schemas: Option<&ClassSchemaIndex>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for cwe_id in IN_SCOPE_CWES {
        let (f, _hits, _return_hits, _field_mutation_paths) = analyze_for_cwe(
            file,
            func,
            cwe_id,
            rules,
            function_index,
            summaries,
            naming_env,
            contracts,
            class_index,
            class_hierarchy,
            class_schemas,
        );
        findings.extend(f);
    }
    findings
}

/// Phase 2 (`engine::summary`): walks `func` once per CWE to collect the raw per-parameter
/// facts a `FunctionSummary` is built from, composing into already-known callee summaries
/// exactly like `analyze_function_composed` does — this *is* the same walk, just consumed
/// differently (facts grouped by contributing parameter, not emitted as `Finding`s in their own
/// right; see `engine::summary`).
// Phase 5 added `contracts` as an 8th explicit parameter alongside the pre-existing Phase 2/3
// threading (`function_index`, `summaries`, `naming_env`) - bundling into a struct here would
// duplicate `Ctx`, which `analyze_for_cwe` already builds from these same arguments.
#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_summary_facts(
    file: &Path,
    func: &FunctionIr,
    cwe_id: &str,
    rules: &RuleSet,
    function_index: &FunctionIndex,
    summaries: &SummaryTable,
    naming_env: &NamingEnvironment,
    contracts: Option<&[ApiContract]>,
    class_index: &ClassIndex,
    class_hierarchy: &ClassHierarchyIndex,
    class_schemas: &ClassSchemaIndex,
) -> (Vec<SinkHit>, Vec<ReturnHit>, FieldMutationPaths) {
    let (_findings, hits, return_hits, field_mutation_paths) = analyze_for_cwe(
        file,
        func,
        cwe_id,
        rules,
        Some(function_index),
        Some(summaries),
        Some(naming_env),
        contracts,
        Some(class_index),
        Some(class_hierarchy),
        Some(class_schemas),
    );
    (hits, return_hits, field_mutation_paths)
}

#[allow(clippy::too_many_arguments)]
fn analyze_for_cwe(
    file: &Path,
    func: &FunctionIr,
    cwe_id: &str,
    rules: &RuleSet,
    function_index: Option<&FunctionIndex>,
    summaries: Option<&SummaryTable>,
    naming_env: Option<&NamingEnvironment>,
    contracts: Option<&[ApiContract]>,
    class_index: Option<&ClassIndex>,
    class_hierarchy: Option<&ClassHierarchyIndex>,
    class_schemas: Option<&ClassSchemaIndex>,
) -> (
    Vec<Finding>,
    Vec<SinkHit>,
    Vec<ReturnHit>,
    FieldMutationPaths,
) {
    let mut dfg = Dfg::new();
    let mut tainted: Tainted = HashMap::new();
    // Sources are data-driven, not hardcoded: the loader (contracts/detection-rule-schema.md)
    // already guarantees every in-scope CWE has a `source` rule, and Phase 1's is always
    // `{parameter: any}` (research.md #2) — but this reads that rule rather than assuming it,
    // so a future, differently-scoped source pattern doesn't silently get ignored.
    if source_is_any_parameter(rules, cwe_id) {
        for param in &func.parameters {
            let node = dfg.record(
                None,
                func.start_line,
                func.name.clone(),
                file.to_path_buf(),
                format!("source: parameter '{param}'"),
            );
            tainted.insert(
                param.clone(),
                TaintValue {
                    node,
                    params: BTreeSet::from([param.clone()]),
                },
            );
        }
    }

    for r in rules.for_kind(cwe_id, Kind::Source) {
        match &r.pattern {
            Pattern::Parameter { parameter } => {
                if parameter.starts_with("request") {
                    if !tainted.contains_key("request") {
                        let node = dfg.record(
                            None,
                            func.start_line,
                            func.name.clone(),
                            file.to_path_buf(),
                            "source: request".to_string(),
                        );
                        tainted.insert(
                            "request".to_string(),
                            TaintValue {
                                node,
                                params: BTreeSet::from(["request".to_string()]),
                            },
                        );
                    }
                } else if parameter != "any" && !tainted.contains_key(parameter) {
                    let node = dfg.record(
                        None,
                        func.start_line,
                        func.name.clone(),
                        file.to_path_buf(),
                        format!("source: {parameter}"),
                    );
                    tainted.insert(
                        parameter.clone(),
                        TaintValue {
                            node,
                            params: BTreeSet::from([parameter.clone()]),
                        },
                    );
                }
            }
            Pattern::Call { call, .. } => {
                if call.starts_with("request.") && !tainted.contains_key("request") {
                    let node = dfg.record(
                        None,
                        func.start_line,
                        func.name.clone(),
                        file.to_path_buf(),
                        "source: request".to_string(),
                    );
                    tainted.insert(
                        "request".to_string(),
                        TaintValue {
                            node,
                            params: BTreeSet::from(["request".to_string()]),
                        },
                    );
                }
            }
            _ => {}
        }
    }

    // Phase 23 (design spec 3.2, "Field-Sensitive Class Instance Summaries"): for a method
    // (`func.class_name.is_some()`), also seed every `self.field`/`this.field` name its own body
    // ever mentions as a pseudo-source — the exact same treatment already given to every
    // parameter above (module doc: "Sources are function parameters"), just extended to the
    // receiver's fields so a method that only *reads* a field (never receives it as a param) —
    // e.g. `run()` reading `self.raw_cmd` — still gets a real `SinkHit`/`ReturnHit` recorded
    // for it, distinguishable from a genuine parameter by its `self.`/`this.` prefix (split out
    // into `FunctionSummary.field_sink_paths` by `engine::summary`, not `param_sink_paths`). A
    // field reassigned before any read simply overwrites this seed via the ordinary `Stmt::Assign`
    // handling below, exactly like a reassigned parameter would.
    if func.class_name.is_some() {
        let mut field_names = BTreeSet::new();
        collect_receiver_field_names(&func.body, func.receiver_var.as_deref(), &mut field_names);
        for field in field_names {
            if !tainted.contains_key(&field) {
                let node = dfg.record(
                    None,
                    func.start_line,
                    func.name.clone(),
                    file.to_path_buf(),
                    format!("source: receiver field '{field}'"),
                );
                tainted.insert(
                    field.clone(),
                    TaintValue {
                        node,
                        params: BTreeSet::from([field]),
                    },
                );
            }
        }
    }

    // Phase 23: every class this same file defines at least one method for — used to recognize
    // `var = ClassName(...)` as instantiating a tracked receiver (`Ctx::receiver_state`) even
    // before any of its methods have been called. A borrowed lookup into the caller's
    // once-per-scan `ClassIndex` (`build_class_index`), not a per-function-walk O(scanned
    // functions) linear scan — review flagged the original per-function scan as a latent perf
    // risk against the plan's binding `<25ms` full-scan budget on a larger codebase.
    let known_classes: Option<&BTreeSet<String>> = class_index.and_then(|ci| ci.get(file));
    // Phase 23, Task 4 (design spec 3.4): every interface/ABC this same file declares, and which
    // concrete classes/structs implement it — a borrowed lookup into the caller's once-per-scan
    // `ClassHierarchyIndex` (`naming::build_class_hierarchy_index`), mirroring `known_classes`
    // above.
    let interface_impls: Option<&HashMap<String, BTreeSet<String>>> =
        class_hierarchy.and_then(|chi| chi.get(file));

    // Phase 23, Task 5 (design spec 3.5, "DTO / Dataclass Recursive Unpacking"): a parameter
    // whose *declared* type names a known local class/struct/dataclass in this same file also
    // seeds each of that type's own fields (recursively, for a nested field whose own type is
    // itself a known local DTO) as `"<param>.<field>"` pseudo-sources — `payload: UserInputDTO`
    // doesn't just taint the bare `payload` name (already covered by the
    // `source_is_any_parameter` loop above); a handler that always reads
    // `payload.username`/`payload.email` rather than the bare parameter must still be recognized
    // as tainted (recall bottleneck #5, "Non-Standard Entrypoint Sourcing"). Each pseudo-source's
    // contributing identity is the REAL parameter name (`payload`), not the dotted field name —
    // so cross-function composition (`param_sink_paths`, keyed by a callee's actual parameter
    // list) needs zero changes to see through this exactly like it already does for a plain
    // tainted parameter; only the seeded *name* in `tainted` is new. A borrowed lookup into the
    // caller's once-per-scan `ClassSchemaIndex` (`build_class_schema_index`), mirroring
    // `known_classes`/`interface_impls` above — not re-derived per function analyzed.
    let file_schemas: Option<&ClassFieldSchema> = class_schemas.and_then(|cs| cs.get(file));
    if let Some(schemas) = file_schemas {
        for (pname, ptype) in func.parameters.iter().zip(func.param_types.iter()) {
            let Some(ty) = ptype else { continue };
            if !schemas.contains_key(ty) {
                continue;
            }
            let mut field_names = BTreeSet::new();
            let mut visited = BTreeSet::new();
            collect_dto_field_names(ty, schemas, &mut visited, pname, 0, &mut field_names);
            for field in field_names {
                if tainted.contains_key(&field) {
                    continue;
                }
                let node = dfg.record(
                    None,
                    func.start_line,
                    func.name.clone(),
                    file.to_path_buf(),
                    format!("source: DTO field '{field}'"),
                );
                tainted.insert(
                    field,
                    TaintValue {
                        node,
                        params: BTreeSet::from([pname.clone()]),
                    },
                );
            }
        }
    }

    let mut findings = Vec::new();
    let mut hits = Vec::new();
    let mut return_hits = Vec::new();
    let mut ctx = Ctx {
        dfg: &mut dfg,
        rules,
        cwe_id,
        file,
        func_name: &func.name,
        findings: &mut findings,
        hits: &mut hits,
        return_hits: &mut return_hits,
        function_index,
        summaries,
        naming_env,
        contracts,
        known_classes,
        receiver_state: HashMap::new(),
    };

    // Phase 23, Task 4 (design spec 3.4): a parameter whose *declared* type names a known
    // interface/ABC starts tracked as a receiver too, exactly like `bind_constructor_call` seeds
    // a concrete `ClassName(...)` instantiation below — except seeded from a static type
    // annotation instead of an instantiation call, and fanned out across *every* registered
    // implementer (CHA over-approximation) rather than one concrete class. This is the entry
    // point for interface-dispatch resolution: `chain_receiver_method_call` below already fans
    // out over `ReceiverState::candidate_classes` regardless of how many candidates it holds, so
    // seeding more than one here is all that's new.
    if let Some(impls) = interface_impls {
        for (pname, ptype) in func.parameters.iter().zip(func.param_types.iter()) {
            if let Some(ty) = ptype
                && let Some(candidates) = impls.get(ty)
                && !candidates.is_empty()
            {
                ctx.receiver_state
                    .entry(pname.clone())
                    .or_insert_with(|| ReceiverState {
                        candidate_classes: candidates.iter().cloned().collect(),
                        fields: HashMap::new(),
                    });
            }
        }
    }

    walk_block(&func.body, &mut tainted, &mut ctx);

    // Phase 23: the field-keyed analog of `return_hits` above, but read from the walk's *final*
    // taint state rather than collected at explicit `return` points — a receiver field has no
    // single "return statement" analog; the state `tainted` settles into once the whole body
    // (including every `If` branch's own fold-back, `walk_if`'s existing merge) has been walked
    // *is* "this field's value when the method returns to its caller," which is exactly what the
    // next method call on the same receiver needs (`chain_receiver_method_call` below).
    let mut field_mutation_paths: FieldMutationPaths = HashMap::new();
    if func.class_name.is_some() {
        for (name, tv) in &tainted {
            if let Some(field) = receiver_field_name(name, func.receiver_var.as_deref()) {
                field_mutation_paths.insert(field.to_string(), ctx.dfg.path_to(tv.node));
            }
        }
    }

    (findings, hits, return_hits, field_mutation_paths)
}

/// `self.field`/`this.field` -> `Some("field")`; anything else (including a bare `"self"`/
/// `"this"`) -> `None`. `self`/`this` are always recognized (Python's/JS's fixed receiver
/// keyword); `receiver_var`, when supplied, additionally recognizes `<receiver_var>.field` —
/// Go's own per-method receiver identifier (`FunctionIr::receiver_var`), which has no fixed
/// keyword at all (Phase 23, Task 4, design spec 3.4). The one place both the pseudo-source
/// seeding above and the final-state scan agree on what counts as a receiver field, so they
/// can't drift out of sync with each other or with `engine::summary`'s own `param`-vs-`field`
/// split of `SinkHit`/`ReturnHit`.
pub(crate) fn receiver_field_name<'a>(
    name: &'a str,
    receiver_var: Option<&str>,
) -> Option<&'a str> {
    name.strip_prefix("self.")
        .or_else(|| name.strip_prefix("this."))
        .or_else(|| receiver_var.and_then(|r| name.strip_prefix(&format!("{r}."))))
}

/// Collects every `self.field`/`this.field`/`<receiver_var>.field` dotted name mentioned
/// anywhere in `stmts` — both reads (`Expr::Name`) and assignment targets (`Stmt::Assign.target`,
/// already flattened to the same dotted-string shape by the parser) — used to seed a method's
/// receiver fields as pseudo-sources (see `analyze_for_cwe` above). Mirrors
/// `collect_calls_in_stmts`/`collect_calls_in_expr` in `engine::summary`'s own shape: one
/// exhaustive `Stmt`/`Expr` walk, generic across whichever frontend produced the IR.
fn collect_receiver_field_names(
    stmts: &[Stmt],
    receiver_var: Option<&str>,
    out: &mut BTreeSet<String>,
) {
    for stmt in stmts {
        match stmt {
            Stmt::Assign { target, value, .. } => {
                if receiver_field_name(target, receiver_var).is_some() {
                    out.insert(target.clone());
                }
                collect_receiver_field_names_expr(value, receiver_var, out);
            }
            Stmt::ExprStmt { expr, .. } => {
                collect_receiver_field_names_expr(expr, receiver_var, out)
            }
            Stmt::Return { value: Some(e), .. } => {
                collect_receiver_field_names_expr(e, receiver_var, out)
            }
            Stmt::Return { value: None, .. } | Stmt::Raise { .. } | Stmt::Other { .. } => {}
            Stmt::With {
                context_expr, body, ..
            } => {
                collect_receiver_field_names_expr(context_expr, receiver_var, out);
                collect_receiver_field_names(body, receiver_var, out);
            }
            Stmt::If {
                cond,
                then_branch,
                else_branch,
                ..
            } => {
                collect_receiver_field_names_expr(cond, receiver_var, out);
                collect_receiver_field_names(then_branch, receiver_var, out);
                collect_receiver_field_names(else_branch, receiver_var, out);
            }
            Stmt::ForEach { iterable, body, .. } => {
                collect_receiver_field_names_expr(iterable, receiver_var, out);
                collect_receiver_field_names(body, receiver_var, out);
            }
            Stmt::Destructure { value, .. } => {
                collect_receiver_field_names_expr(value, receiver_var, out)
            }
        }
    }
}

fn collect_receiver_field_names_expr(
    expr: &Expr,
    receiver_var: Option<&str>,
    out: &mut BTreeSet<String>,
) {
    match expr {
        Expr::Name { name, .. } => {
            if receiver_field_name(name, receiver_var).is_some() {
                out.insert(name.clone());
            }
        }
        Expr::Call { target, args, .. } => {
            if let CallTarget::MethodOnExpr { object, .. } = target {
                collect_receiver_field_names_expr(object, receiver_var, out);
            }
            for a in args {
                collect_receiver_field_names_expr(a, receiver_var, out);
            }
        }
        Expr::BinOp { left, right, .. } => {
            collect_receiver_field_names_expr(left, receiver_var, out);
            collect_receiver_field_names_expr(right, receiver_var, out);
        }
        Expr::FString { parts, .. } => {
            for p in parts {
                if let FStringPart::Interpolation(e) = p {
                    collect_receiver_field_names_expr(e, receiver_var, out);
                }
            }
        }
        Expr::Collection { elements, .. } => {
            for e in elements {
                collect_receiver_field_names_expr(e, receiver_var, out);
            }
        }
        Expr::Dict { entries, .. } => {
            for (k, v) in entries {
                collect_receiver_field_names_expr(k, receiver_var, out);
                collect_receiver_field_names_expr(v, receiver_var, out);
            }
        }
        Expr::Subscript {
            value, subscript, ..
        } => {
            collect_receiver_field_names_expr(value, receiver_var, out);
            collect_receiver_field_names_expr(subscript, receiver_var, out);
        }
        Expr::Literal { .. } | Expr::Other { .. } => {}
    }
}

/// Threaded through the recursive walk so its many small helper functions don't need a dozen
/// positional parameters each.
struct Ctx<'a> {
    dfg: &'a mut Dfg,
    rules: &'a RuleSet,
    cwe_id: &'a str,
    file: &'a Path,
    func_name: &'a str,
    findings: &'a mut Vec<Finding>,
    /// Phase 2: every sink/return hit found, for `engine::summary` to build a `FunctionSummary`
    /// from (unused by Phase 1's own standalone callers, harmless to populate regardless).
    hits: &'a mut Vec<SinkHit>,
    return_hits: &'a mut Vec<ReturnHit>,
    /// Phase 2 composition inputs (research.md #1-2) — all three `None` in Phase 1's original
    /// standalone mode. Phase 3 (`specs/005-cross-file-interprocedural-taint`) adds
    /// `naming_env`, consulted before the same-file lookup `function_index` alone provided
    /// (`naming::resolve_call_target`'s "three tiers, not two").
    function_index: Option<&'a FunctionIndex<'a>>,
    summaries: Option<&'a SummaryTable>,
    naming_env: Option<&'a NamingEnvironment>,
    /// Phase 5 (`specs/008-cross-service-http-taint`, research.md #5): parsed API Contracts
    /// (`--contract`), consulted alongside `naming_env` when a call doesn't resolve via Phase
    /// 3/4's package-boundary resolution — `None` throughout Phase 1-4's own call paths.
    contracts: Option<&'a [ApiContract]>,
    /// Phase 23 (design spec 3.2): every class this same file defines a method for — a borrowed
    /// lookup into the caller's once-per-scan `ClassIndex` (`build_class_index`), consulted to
    /// recognize `var = ClassName(...)` as instantiating a tracked receiver rather than an
    /// ordinary, unresolved call. `None` when no class in this file defines any method at all.
    known_classes: Option<&'a BTreeSet<String>>,
    /// Phase 23: object-variable name -> its tracked receiver instance state, live only for the
    /// duration of this one function's own walk — never a `FunctionSummary` concern itself (a
    /// `FunctionSummary`'s `field_sink_paths`/`field_mutation_paths` are the *callee*-side facts
    /// this state is built from at each call site; see `chain_receiver_method_call`).
    receiver_state: HashMap<String, ReceiverState>,
}

/// One receiver (class-instance) local variable's tracked field taint, within the one function
/// currently being walked (Phase 23, design spec 3.2). `fields` reuses `Tainted`'s exact shape
/// (a DFG node for path reconstruction, plus the contributing identities) so splicing a
/// cross-method flow uses the same `Dfg::record_with_splice` mechanism every other composed flow
/// already does (design spec 3.2's "exact SARIF flow fidelity" requirement).
struct ReceiverState {
    /// The concrete class(es) `.method()` calls on this receiver should resolve against.
    /// Exactly one entry for a concrete `var = ClassName(...)` instantiation (Task 2,
    /// `bind_constructor_call`) — more than one when this receiver is a parameter/variable whose
    /// *declared* type is an interface/ABC with multiple known implementers (Phase 23, Task 4,
    /// design spec 3.4: CHA fan-out, seeded in `analyze_for_cwe`). `chain_receiver_method_call`
    /// resolves *every* candidate and unions the resulting facts — a single-candidate vec behaves
    /// identically to Task 2's original one-class resolution, so this is a strict generalization,
    /// not a behavior change for the concrete case.
    candidate_classes: Vec<String>,
    fields: Tainted,
}

/// Resolves `class_name`'s `method_name` to its `FunctionIr`, defined in the same `file` (Phase
/// 23 scopes instance-state chaining to same-file classes, like `CallTarget::Dotted`'s own
/// module-alias resolution in `naming::resolve_call_target`). Tries the bare method name first
/// (Python's convention — a method keeps its own unqualified name, `FunctionIr::class_name`
/// carries the class separately) and falls back to `"ClassName.method"` (JS/TS's convention,
/// `ir::javascript`'s `class_declaration` handling) — so this one function resolves either
/// frontend's shape without either needing to know about the other.
fn resolve_class_method<'a>(
    class_name: &str,
    method_name: &str,
    file: &Path,
    fi: &FunctionIndex<'a>,
) -> Option<&'a FunctionIr> {
    if let Some(&fir) = fi.get(&(file.to_path_buf(), method_name.to_string()))
        && fir.class_name.as_deref() == Some(class_name)
    {
        return Some(fir);
    }
    let qualified = format!("{class_name}.{method_name}");
    fi.get(&(file.to_path_buf(), qualified)).copied()
}

/// Resolves `class_name`'s constructor method — Python's `__init__` or JS/TS's `constructor`,
/// tried in that order via the same `resolve_class_method` both ordinary methods use. One
/// function, no per-language branching in the caller (`bind_constructor_call`).
fn resolve_constructor<'a>(
    class_name: &str,
    file: &Path,
    fi: &FunctionIndex<'a>,
) -> Option<&'a FunctionIr> {
    resolve_class_method(class_name, "__init__", file, fi)
        .or_else(|| resolve_class_method(class_name, "constructor", file, fi))
}

/// `var = ClassName(args...)` (Phase 23, design spec 3.2): starts tracking `var` as a receiver
/// of class `class_name`, seeding its field state from `class_name`'s constructor summary (if
/// any exists and reaches a field via `field_mutation_paths`) exactly like
/// `chain_receiver_method_call` seeds it from an ordinary method below — a constructor is
/// composed the same way any other method is, just triggered by instantiation instead of an
/// explicit `.method()` call, and always starts a *fresh* `ReceiverState` (a previous binding of
/// the same variable name, if any, is discarded — reassignment to a new instance must not leak
/// the old instance's field taint).
/// Deliberately conservative like `conservative_call_default` elsewhere in this module: any one
/// tainted argument is treated as tainting *every* field the constructor is known to mutate, not
/// mapped per-parameter — `field_mutation_paths` only records *that* a field can become tainted
/// from some parameter, not which one, so this is the same "any tainted operand taints the whole
/// result" trade-off already made throughout this engine (module doc), not a new one.
fn bind_constructor_call(
    var_name: &str,
    class_name: &str,
    args: &[Expr],
    line: usize,
    tainted: &Tainted,
    ctx: &mut Ctx,
) {
    let mut fields: Tainted = HashMap::new();
    if let (Some(fi), Some(sums)) = (ctx.function_index, ctx.summaries)
        && let Some(ctor) = resolve_constructor(class_name, ctx.file, fi)
        && let Some(summary) = sums.get(&(
            ctx.file.to_path_buf(),
            ctor.name.clone(),
            ctx.cwe_id.to_string(),
        ))
        && !summary.field_mutation_paths.is_empty()
        && let Some(prefix) = args.iter().find_map(|a| eval_taint(a, tainted, ctx))
    {
        // `ctor.name` is already `"ClassName.constructor"` under JS/TS's qualified-name
        // convention, but bare (`"__init__"`) under Python's — display consistently either way.
        let ctor_label = if ctor.name.contains('.') {
            ctor.name.clone()
        } else {
            format!("{class_name}.{}", ctor.name)
        };
        for (field, template) in &summary.field_mutation_paths {
            let node = ctx.dfg.record_with_splice(
                Some(prefix.node),
                line,
                ctx.func_name.to_string(),
                ctx.file.to_path_buf(),
                format!("propagator: call to '{ctor_label}'"),
                template.clone(),
            );
            fields.insert(
                field.clone(),
                TaintValue {
                    node,
                    params: prefix.params.clone(),
                },
            );
        }
    }
    ctx.receiver_state.insert(
        var_name.to_string(),
        ReceiverState {
            candidate_classes: vec![class_name.to_string()],
            fields,
        },
    );
}

/// Recognizes `expr` as `obj.method(...)` where `obj` is a currently-tracked receiver, and if so
/// chains it via `chain_receiver_method_call` (Phase 23, design spec 3.2). One shared check for
/// every statement shape that can contain a receiver-method call as more than a bare statement
/// on its own line (review finding #2): a *captured* result (`result = obj.method(...)`, the
/// `Stmt::Assign` case) or a returned one (`return obj.method(...)`, the `Stmt::Return` case)
/// chains identically to the bare-statement `Stmt::ExprStmt` case — the call's effect on `obj`'s
/// tracked field state (and any sink it reaches) doesn't depend on what the caller does with the
/// call's own return value. A dotted call nested further inside a larger expression (e.g. as one
/// argument of another call) is not recognized here — same scope limit as this module's other
/// call-composition tiers (`resolve_call`'s own "one hop" comment), disclosed in the task report
/// rather than silently assumed away.
fn maybe_chain_receiver_call(expr: &Expr, line: usize, tainted: &Tainted, ctx: &mut Ctx) {
    if let Expr::Call {
        target: CallTarget::Dotted(dotted),
        args,
        ..
    } = expr
        && let Some((obj_name, method_name)) = dotted.split_once('.')
        && !method_name.contains('.')
        && ctx.receiver_state.contains_key(obj_name)
    {
        chain_receiver_method_call(obj_name, method_name, args, line, tainted, ctx);
    }
}

/// `obj.method(...)` where `obj` is a tracked receiver (Phase 23, design spec 3.2) — the
/// inter-method state chaining `analyze_function_composed` needs: composes both directions
/// against `method`'s own `FunctionSummary` in one pass —
///
/// - **incoming**: for every field in `obj`'s currently-tainted field state that `method` reads
///   and turns into a sink (`field_sink_paths`), emits the finding/`SinkHit` right here, with a
///   `code_flow` spliced from the real prefix (however `obj`'s field became tainted — a
///   constructor call, or an earlier method call, both recorded with real `Dfg` nodes) through a
///   real "call to `obj.method`" step to `method`'s own real sink-path template (design spec
///   3.2's "exact SARIF flow fidelity": no flattening, every intermediate step is real).
/// - **outgoing**: if this call itself carries a tainted argument, marks every field in
///   `method`'s own `field_mutation_paths` as now-tainted on `obj`, so a *third* call further
///   down the same function sees it too.
///
/// Same conservative "any tainted argument" trade-off as `bind_constructor_call` — see its own
/// doc comment.
///
/// Phase 23, Task 4 (design spec 3.4): `obj`'s `ReceiverState::candidate_classes` may name more
/// than one class — an interface/ABC-typed receiver with several registered implementers (CHA
/// fan-out) rather than one concrete class. Every candidate is resolved independently and the
/// results are unioned: **incoming** is checked against the *same* pre-call field snapshot for
/// every candidate (each candidate is a mutually exclusive hypothesis about which concrete type
/// `obj` actually is at runtime — one candidate's own outgoing effect below must never leak into
/// another candidate's incoming check for this same call), and **outgoing** writes every
/// candidate's own mutated fields into `obj`'s tracked state, so a later call sees a field as
/// "possibly tainted" if *any* candidate implementation would taint it. This is a deliberate,
/// disclosed CHA-vs-points-to precision trade-off (module doc / design spec 3.4's "known,
/// industry-standard limitation of CHA" — see task-4-report.md), not a bug: a concrete receiver
/// (Task 2) always has exactly one candidate, so this degenerates to the original single-class
/// behavior byte-for-byte.
fn chain_receiver_method_call(
    obj_name: &str,
    method_name: &str,
    args: &[Expr],
    line: usize,
    tainted: &Tainted,
    ctx: &mut Ctx,
) {
    let Some((fi, sums)) = ctx.function_index.zip(ctx.summaries) else {
        return;
    };
    let Some(candidates) = ctx
        .receiver_state
        .get(obj_name)
        .map(|r| r.candidate_classes.clone())
    else {
        return;
    };
    let resolved: Vec<&FunctionSummary> = candidates
        .iter()
        .filter_map(|class_name| {
            let callee = resolve_class_method(class_name, method_name, ctx.file, fi)?;
            sums.get(&(
                ctx.file.to_path_buf(),
                callee.name.clone(),
                ctx.cwe_id.to_string(),
            ))
        })
        .collect();
    if resolved.is_empty() {
        return;
    }

    // Incoming: does this call observe a field of `obj` that's already tainted, and does some
    // candidate's `method` turn that field into a sink? Checked against the same pre-call field
    // state for every candidate (see doc comment above).
    for summary in &resolved {
        for (field, sink_paths) in &summary.field_sink_paths {
            let Some(field_tv) = ctx
                .receiver_state
                .get(obj_name)
                .and_then(|r| r.fields.get(field))
                .cloned()
            else {
                continue;
            };
            for template in sink_paths.clone() {
                let mut code_flow = ctx.dfg.path_to(field_tv.node);
                code_flow.push(CodeFlowStep {
                    line,
                    message: format!("propagator: call to '{obj_name}.{method_name}'"),
                    function: ctx.func_name.to_string(),
                    file: ctx.file.to_path_buf(),
                });
                let message = template
                    .last()
                    .map(|s| {
                        s.message
                            .strip_prefix("sink: ")
                            .unwrap_or(&s.message)
                            .to_string()
                    })
                    .unwrap_or_default();
                code_flow.extend(template);
                record_hit_and_finding(ctx, field_tv.params.clone(), code_flow, message);
            }
        }
    }

    // Outgoing: does this call itself pass a tainted argument that some candidate's `method`
    // writes into one of its own fields? Every candidate's mutated fields are unioned into
    // `obj`'s tracked state (CHA over-approximation, see doc comment above).
    //
    // The `resolved.iter().any(...)` guard must run *before* `eval_taint` is ever called on the
    // arguments, not just before acting on its result: `eval_taint` isn't pure — on an
    // `Expr::Call` argument it can walk into a callee's body (`walk_specialized_block`) and push
    // findings into `ctx.findings` as a side effect. For a receiver-method call whose every
    // candidate mutates no fields at all (e.g. a pure getter), the arguments must not be
    // taint-evaluated here at all — for a bare `Stmt::ExprStmt`, this call site is the only place
    // its arguments are evaluated at all, so evaluating them unconditionally would be new,
    // broader finding-emission behavior on Task 2's existing path, not a pure generalization.
    if resolved.iter().any(|s| !s.field_mutation_paths.is_empty())
        && let Some(prefix) = args.iter().find_map(|a| eval_taint(a, tainted, ctx))
    {
        for summary in &resolved {
            if summary.field_mutation_paths.is_empty() {
                continue;
            }
            for (field, template) in &summary.field_mutation_paths {
                let node = ctx.dfg.record_with_splice(
                    Some(prefix.node),
                    line,
                    ctx.func_name.to_string(),
                    ctx.file.to_path_buf(),
                    format!("propagator: call to '{obj_name}.{method_name}'"),
                    template.clone(),
                );
                if let Some(state) = ctx.receiver_state.get_mut(obj_name) {
                    state.fields.insert(
                        field.clone(),
                        TaintValue {
                            node,
                            params: prefix.params.clone(),
                        },
                    );
                }
            }
        }
    }
}

/// Walks one block, mutating `tainted` in place and appending any findings to `ctx.findings`.
/// Returns whether this block unconditionally exits (`raise`/`return` reached) — used by `If`
/// handling to decide how to fold branch-local taint state back into the continuation.
fn walk_block(stmts: &[Stmt], tainted: &mut Tainted, ctx: &mut Ctx) -> bool {
    for stmt in stmts {
        match stmt {
            Stmt::Assign {
                target,
                value,
                line,
            } => {
                check_sinks_in_expr(value, tainted, ctx);
                if let Expr::Dict { entries, .. } = value {
                    for (k, v) in entries {
                        if let Expr::Literal {
                            text: Some(key_str),
                            ..
                        } = k
                        {
                            let key_name1 = format!("{target}[\"{key_str}\"]");
                            let key_name2 = format!("{target}['{key_str}']");
                            if let Some(tv) = eval_taint(v, tainted, ctx) {
                                let node = ctx.dfg.record(
                                    Some(tv.node),
                                    *line,
                                    ctx.func_name.to_string(),
                                    ctx.file.to_path_buf(),
                                    format!("propagator: assigned to '{key_name1}'"),
                                );
                                tainted.insert(
                                    key_name1.clone(),
                                    TaintValue {
                                        node,
                                        params: tv.params.clone(),
                                    },
                                );
                                tainted.insert(
                                    key_name2,
                                    TaintValue {
                                        node,
                                        params: tv.params,
                                    },
                                );
                            } else {
                                tainted.remove(&key_name1);
                                tainted.remove(&key_name2);
                            }
                        }
                    }
                }
                match eval_taint(value, tainted, ctx) {
                    Some(tv) => {
                        let node = ctx.dfg.record(
                            Some(tv.node),
                            *line,
                            ctx.func_name.to_string(),
                            ctx.file.to_path_buf(),
                            format!("propagator: assigned to '{target}'"),
                        );
                        tainted.insert(
                            target.clone(),
                            TaintValue {
                                node,
                                params: tv.params,
                            },
                        );
                    }
                    None => {
                        tainted.remove(target);
                    }
                }
                // Phase 23 (design spec 3.2): `obj = ClassName(...)` — start tracking `obj` as a
                // receiver whose fields `__init__` may have already tainted, so a *later*
                // `obj.method()` call (below) can see it even though `obj` was never itself
                // passed as a parameter anywhere.
                if let Expr::Call {
                    target: CallTarget::Name(class_name),
                    args,
                    ..
                } = value
                    && ctx.known_classes.is_some_and(|s| s.contains(class_name))
                {
                    bind_constructor_call(target, class_name, args, *line, tainted, ctx);
                }
                // Phase 23 (review finding #2): `result = obj.method(...)` — a *captured* call
                // result, not just a bare-statement call. Chains the same way the bare-statement
                // case below does; the captured result itself isn't further specially tracked
                // (this engine's normal `eval_taint` above already decided whether `result` is
                // tainted from the call's own argument taint, same as any unresolved call).
                maybe_chain_receiver_call(value, *line, tainted, ctx);
            }
            Stmt::ExprStmt { expr, line } => {
                check_sinks_in_expr(expr, tainted, ctx);
                // Phase 23 (design spec 3.2): `obj.method(...)` as its own statement — chains
                // this call's effect on `obj`'s tracked receiver state: does it observe a field
                // already tainted from an earlier call on the same `obj` (-> a cross-method
                // finding), and/or does it itself mutate further fields from a tainted argument
                // (-> updates `obj`'s tracked state for the *next* call).
                maybe_chain_receiver_call(expr, *line, tainted, ctx);
                // Phase 23, Task 5 (design spec 3.5): `cmd.Flags().StringVar(&name, ...)` as its
                // own statement — a Go cobra flag-binding call, seeding `name` as a fresh
                // pseudo-source for the rest of this function's walk (see
                // `maybe_bind_cli_flag_var`'s own doc comment for why this is hooked here rather
                // than as an `eval_taint` source-call recognition like argparse's).
                maybe_bind_cli_flag_var(expr, *line, tainted, ctx);
            }
            Stmt::Return {
                value: Some(expr),
                line,
            } => {
                check_sinks_in_expr(expr, tainted, ctx);
                // Phase 23 (review finding #2): `return obj.method(...)`.
                maybe_chain_receiver_call(expr, *line, tainted, ctx);
                let tv = eval_taint(expr, tainted, ctx);
                let is_str_ret = is_string_building_shape(expr)
                    || match expr {
                        Expr::Call { target, args, .. } => {
                            if let (Some(fi), Some(sums)) = (ctx.function_index, ctx.summaries) {
                                if let Some((callee_file, name, _, _)) = resolve_call(
                                    target,
                                    args,
                                    ctx.file,
                                    fi,
                                    ctx.naming_env,
                                    ctx.contracts,
                                    Some(&ctx.rules.custom_dispatch_methods),
                                    Some(&ctx.rules.custom_queue_methods),
                                ) {
                                    sums.get(&(callee_file, name, ctx.cwe_id.to_string()))
                                        .is_some_and(|s| {
                                            s.param_sink_paths.values().any(|v| !v.is_empty())
                                        })
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        }
                        _ => false,
                    };
                if sink_is_return_value(ctx.rules, ctx.cwe_id)
                    && is_str_ret
                    && let Some(t) = &tv
                {
                    emit_finding(
                        ctx,
                        t.clone(),
                        *line,
                        "sink: function return value".to_string(),
                    );
                }
                // Phase 2 (research.md #4-5): the generic "this function's return is tainted"
                // fact, independent of CWE-079's specific return-as-sink pattern above — needed
                // so any CWE's summary can tell a caller whether a callee's return propagates
                // taint (FR-002).
                if let Some(t) = tv {
                    let path = ctx.dfg.path_to(t.node);
                    ctx.return_hits.push(ReturnHit {
                        params: t.params,
                        path,
                    });
                }
                return true;
            }
            Stmt::Return { value: None, .. } | Stmt::Raise { .. } => return true,
            Stmt::With {
                context_expr,
                target,
                body,
                line,
            } => {
                check_sinks_in_expr(context_expr, tainted, ctx);
                match eval_taint(context_expr, tainted, ctx) {
                    Some(tv) => {
                        if let Some(name) = target {
                            let node = ctx.dfg.record(
                                Some(tv.node),
                                *line,
                                ctx.func_name.to_string(),
                                ctx.file.to_path_buf(),
                                format!("propagator: bound to '{name}'"),
                            );
                            tainted.insert(
                                name.clone(),
                                TaintValue {
                                    node,
                                    params: tv.params,
                                },
                            );
                        }
                    }
                    None => {
                        if let Some(name) = target {
                            tainted.remove(name);
                        }
                    }
                }
                if walk_block(body, tainted, ctx) {
                    return true;
                }
            }
            Stmt::If {
                cond,
                cond_identifiers,
                then_branch,
                else_branch,
                ..
            } => {
                if walk_if(
                    cond,
                    cond_identifiers,
                    then_branch,
                    else_branch,
                    tainted,
                    ctx,
                ) {
                    return true;
                }
            }
            Stmt::Other { .. } => {}
            // Phase 23 (design spec 3.1, "Language-Agnostic Collection Lowering"): the one
            // generic handler for every frontend's comprehension/`.map()`/`.filter()`/
            // `.forEach()`/range-loop lowering — `ir::parser`/`ir::javascript`/`ir::golang` all
            // produce this same shape, so no per-language taint logic lives here.
            Stmt::ForEach {
                iterable,
                binding,
                body,
                line,
            } => {
                check_sinks_in_expr(iterable, tainted, ctx);
                let source_taint = eval_taint(iterable, tainted, ctx);
                bind_pattern(binding, source_taint.as_ref(), *line, tainted, ctx);
                // No push/pop of the element binding(s): matches `Stmt::With`'s existing
                // scoping (a bound name stays visible for the remainder of the function), since
                // this engine doesn't model block scoping precisely anywhere else either.
                if walk_block(body, tainted, ctx) {
                    return true;
                }
            }
            Stmt::Destructure {
                binding,
                value,
                line,
            } => {
                check_sinks_in_expr(value, tainted, ctx);
                let source_taint = eval_taint(value, tainted, ctx);
                bind_pattern(binding, source_taint.as_ref(), *line, tainted, ctx);
            }
        }
    }
    false
}

/// Binds every leaf name in `binding` to `source`'s taint (or clears it if `source` is `None`)
/// — the single generic mechanism both `Stmt::ForEach` and `Stmt::Destructure` share (design
/// spec 3.1: one handler regardless of source language or construct). Deliberately conservative
/// like the rest of this module (see `Binding::Tuple`'s own doc comment): every leaf gets the
/// *whole* source's taint, not a precise per-position slice, consistent with
/// `conservative_call_default`'s existing "any tainted operand taints the whole result"
/// philosophy. Crucially, this reuses `eval_taint`'s existing rule that an `Expr::Collection`
/// literal is never tainted as a unit (module doc above) — so a comprehension/`.map()`/
/// destructuring over a *fixed* list/tuple literal never gets treated as an implicitly tainted
/// collection just because it superficially resembles one (BETTER_SCANNER.md #5.2's "collection-
/// unit safety").
fn bind_pattern(
    binding: &Binding,
    source: Option<&TaintValue>,
    line: usize,
    tainted: &mut Tainted,
    ctx: &mut Ctx,
) {
    match binding {
        Binding::Name(name) => {
            if name.is_empty() {
                return;
            }
            match source {
                Some(tv) => {
                    let node = ctx.dfg.record(
                        Some(tv.node),
                        line,
                        ctx.func_name.to_string(),
                        ctx.file.to_path_buf(),
                        format!("propagator: bound to '{name}'"),
                    );
                    tainted.insert(
                        name.clone(),
                        TaintValue {
                            node,
                            params: tv.params.clone(),
                        },
                    );
                }
                None => {
                    tainted.remove(name);
                }
            }
        }
        Binding::Tuple(items) => {
            for item in items {
                bind_pattern(item, source, line, tainted, ctx);
            }
        }
        Binding::Fields(fields) => {
            for (_field_name, sub_binding) in fields {
                bind_pattern(sub_binding, source, line, tainted, ctx);
            }
        }
    }
}

fn extract_sanitized_var_from_cond(cond: &Expr, tainted: &Tainted) -> Option<String> {
    match cond {
        Expr::BinOp {
            left, op, right, ..
        } => {
            if op == "in" {
                if let Expr::Name { name, .. } = &**left
                    && tainted.contains_key(name)
                {
                    return Some(name.clone());
                }
                if let Expr::Name { name, .. } = &**right
                    && tainted.contains_key(name)
                {
                    return Some(name.clone());
                }
            }
        }
        Expr::Call { target, args, .. } => {
            let is_containment = match target {
                CallTarget::MethodOnExpr { attr, .. } => {
                    attr == "contains"
                        || attr == "has"
                        || attr == "includes"
                        || attr == "test"
                        || attr == "match"
                        || attr == "is_match"
                }
                CallTarget::Dotted(d) => {
                    d.ends_with(".contains")
                        || d.ends_with(".has")
                        || d.ends_with(".includes")
                        || d.starts_with("re.")
                        || d.starts_with("regexp.")
                }
                CallTarget::Name(n) => {
                    n == "contains"
                        || n == "has"
                        || n == "includes"
                        || n == "is_match"
                        || n == "match"
                }
            };
            if is_containment {
                for a in args {
                    if let Expr::Name { name, .. } = a
                        && tainted.contains_key(name)
                    {
                        return Some(name.clone());
                    }
                }
            }
        }
        _ => {}
    }
    None
}

fn walk_if(
    cond: &Expr,
    cond_identifiers: &[String],
    then_branch: &[Stmt],
    else_branch: &[Stmt],
    tainted: &mut Tainted,
    ctx: &mut Ctx,
) -> bool {
    let pre_if = tainted.clone();

    let mut then_state = pre_if.clone();
    if let Some(sanitized_var) = extract_sanitized_var_from_cond(cond, &pre_if) {
        let mut cleared_params = BTreeSet::new();
        if let Some(tv) = then_state.get(&sanitized_var) {
            cleared_params.extend(tv.params.iter().cloned());
        }
        cleared_params.insert(sanitized_var.clone());
        then_state.retain(|name, tv| {
            !cleared_params.contains(name) && !tv.params.iter().any(|p| cleared_params.contains(p))
        });
    }

    let then_terminal = walk_block(then_branch, &mut then_state, ctx);

    let (after_if, after_terminal) = if else_branch.is_empty() {
        let mut guard_state = pre_if.clone();
        let mut cleared_params = BTreeSet::new();
        for name in cond_identifiers {
            if let Some(tv) = pre_if.get(name) {
                cleared_params.extend(tv.params.iter().cloned());
            }
            cleared_params.insert(name.clone());
        }
        guard_state.retain(|name, tv| {
            !cleared_params.contains(name) && !tv.params.iter().any(|p| cleared_params.contains(p))
        });
        if then_terminal {
            (guard_state, false)
        } else {
            // No fixture needs a sound merge here (every corpus guard's `then` branch
            // unconditionally exits); this is a conservative, documented fallback for the
            // shape "if <cond>: <falls through>" with no `else`.
            (union_tainted(&guard_state, &then_state), false)
        }
    } else {
        let mut else_state = pre_if.clone();
        let else_terminal = walk_block(else_branch, &mut else_state, ctx);
        match (then_terminal, else_terminal) {
            (true, true) => (HashMap::new(), true),
            (true, false) => (else_state, false),
            (false, true) => (then_state, false),
            (false, false) => (union_tainted(&then_state, &else_state), false),
        }
    };

    *tainted = after_if;
    after_terminal
}

fn union_tainted(a: &Tainted, b: &Tainted) -> Tainted {
    let mut out = a.clone();
    for (k, v) in b {
        out.entry(k.clone()).or_insert_with(|| v.clone());
    }
    out
}

fn call_dotted_name(target: &CallTarget) -> Option<&str> {
    match target {
        CallTarget::Name(n) | CallTarget::Dotted(n) => Some(n.as_str()),
        CallTarget::MethodOnExpr { .. } => None,
    }
}

/// Resolves a call target to its callee's own defining file, name, parsed `FunctionIr`, and how
/// many of the caller's own leading arguments to skip before zipping the rest against the
/// callee's parameters for composition (`arg_offset` — `0` for every Phase 1-4 resolution path;
/// see below for Phase 5's `1`).
///
/// Phase 3 (`specs/005-cross-file-interprocedural-taint`, research.md #1-3): when `naming_env` is
/// supplied, consults it first — an imported local name (`from x import y` then `y(...)`), or a
/// module-alias attribute call (`import x` then `x.y(...)`) — before falling back to a same-file
/// lookup by bare name (`naming::resolve_call_target`'s "three tiers, not two"). `naming_env:
/// None` reproduces Phase 2's same-file-only resolution exactly (FR-008/FR-009) — `Dotted`/
/// `MethodOnExpr` targets never resolve same-file-by-bare-name in that mode, matching Phase 2's
/// original behavior.
///
/// Phase 5 (`specs/008-cross-service-http-taint`, research.md #5, corrected during
/// implementation): when the naming environment doesn't resolve the call and `contracts` is
/// supplied, tries `engine::services`' contract-based resolution as a further tier — never
/// guessed when it also fails to resolve. A resolved cross-service call's own argument *shape*
/// bears no relation to its handler's parameter shape (an outbound `requests.post(url, data)`
/// call's arguments don't correspond positionally to a route handler's own `def handler(request)`
/// signature the way a same-process call's arguments always do) — the call's first argument is
/// always the routing URL/path (never a data payload; that's exactly what `engine::services`
/// matched against the contract to resolve this call at all), so `arg_offset` is `1` in this
/// case: the caller's *second* argument onward is what actually zips against the callee's
/// parameters, positionally, the same way Phase 1-4's own same-process calls already do once
/// that one leading routing argument is set aside.
#[allow(clippy::too_many_arguments)]
fn resolve_call<'a>(
    target: &CallTarget,
    args: &[Expr],
    file: &Path,
    function_index: &'a FunctionIndex<'a>,
    naming_env: Option<&NamingEnvironment>,
    contracts: Option<&[ApiContract]>,
    custom_dispatch: Option<&[String]>,
    custom_queue: Option<&[String]>,
) -> Option<(PathBuf, String, &'a FunctionIr, Vec<Expr>)> {
    if let Some(env) = naming_env {
        if let Some((callee_file, name)) =
            naming::resolve_call_target(target, file, function_index, env)
        {
            let &callee = function_index.get(&(callee_file.clone(), name.clone()))?;
            return Some((callee_file, name, callee, args.to_vec()));
        }
        if let Some((callee_file, name, effective_args)) = tasks::resolve_task_dispatch_custom(
            target,
            args,
            file,
            function_index,
            env,
            custom_dispatch,
            custom_queue,
        ) {
            let &callee = function_index.get(&(callee_file.clone(), name.clone()))?;
            return Some((callee_file, name, callee, effective_args));
        }
    }
    if naming_env.is_none()
        && let CallTarget::Name(name) = target
        && let Some(&callee) = function_index.get(&(file.to_path_buf(), name.clone()))
    {
        return Some((file.to_path_buf(), name.clone(), callee, args.to_vec()));
    }
    let (callee_file, name) =
        services::resolve_cross_service_call(target, args, contracts?, function_index)?;
    let &callee = function_index.get(&(callee_file.clone(), name.clone()))?;
    let effective_args = if services::is_outbound_http_call(target) {
        args.iter().skip(1).cloned().collect()
    } else {
        args.to_vec()
    };
    Some((callee_file, name, callee, effective_args))
}

fn call_name_matches(call: &str, name: &str) -> bool {
    if call == name {
        return true;
    }
    if call == "open" {
        return matches!(
            name,
            "builtins.open" | "io.open" | "os.open" | "aiofiles.open"
        );
    }
    if name.ends_with(&format!(".{call}")) {
        return true;
    }
    // Handle method calls on archive extractor objects, e.g. call = "tarfile.TarFile.extractall" or "zipfile.ZipFile.extractall",
    // while name in code is "tar.extractall" or "zf.extractall".
    if let Some(suffix) = call.rsplit('.').next()
        && matches!(suffix, "extractall" | "extract")
        && (name == suffix || name.ends_with(&format!(".{suffix}")))
    {
        return true;
    }
    false
}

fn pattern_call_matches(pattern: &Pattern, name: &str) -> bool {
    matches!(pattern, Pattern::Call { call, .. } if call_name_matches(call, name))
}

fn pattern_matches_call(pattern: &Pattern, name: &str, keyword_args: &[(String, String)]) -> bool {
    match pattern {
        Pattern::Call {
            call,
            keyword_args: required_kwargs,
        } => {
            if !call_name_matches(call, name) {
                return false;
            }
            if let Some(req_kwargs) = required_kwargs {
                for (k, v) in req_kwargs {
                    let found = keyword_args.iter().any(|(act_k, act_v)| {
                        if act_k != k {
                            return false;
                        }
                        let v_norm = v.trim_matches(['\'', '"']);
                        let act_norm = act_v.trim_matches(['\'', '"']);
                        act_norm.eq_ignore_ascii_case(v_norm)
                    });
                    if !found {
                        return false;
                    }
                }
            }
            true
        }
        _ => false,
    }
}

/// Restricts sink taint-checking to a call's *first* positional argument only — used for sinks
/// whose real-world API genuinely puts the dangerous, code/query-carrying value first and
/// treats every later argument as safe-by-design parameterization (redis-py/node-redis's
/// `EVAL script numkeys key [key ...] arg [arg ...]`, where `script` is always first and the
/// `KEYS`/`ARGV` that follow are data, not code — the identical shape to CWE-089's
/// `cursor.execute(query, params)`).
///
/// `CWE-089` keeps its original unconditional (CWE-wide, not sink-specific) treatment exactly
/// as before this function existed: every CWE-089 sink is `cursor.execute`-shaped in this
/// corpus. The remaining cases are deliberately sink-*name*-specific, not CWE-wide, because nothing
/// else in CWE-943 (e.g. `collection.find`, `db.command`) shares this shape — over-restricting
/// the whole CWE would silently narrow sinks that have no such false-positive risk and no
/// evidence justifying the restriction (constitution Principle IV).
fn sink_taints_first_argument_only(cwe_id: &str, sink_call_name: &str) -> bool {
    cwe_id == "CWE-089"
        || matches!(
            sink_call_name,
            "redis.eval" | "redis_client.eval" | "redisClient.eval"
        )
}

/// Restricts the `return_value` sink (CWE-079) to expressions that structurally *build an HTML
/// string* — an f-string, or `+` concatenation containing HTML tag markers (`<...>`, `<h1>`, `<html>`, etc.).
/// Without this, "the return value is tainted" would fire on any tainted return regardless of type
/// or purpose (e.g. command builders, SQL query builders, path resolvers) — cross-CWE false positives.
fn is_string_building_shape(expr: &Expr) -> bool {
    fn contains_html_markers(e: &Expr) -> bool {
        match e {
            Expr::Literal { text: Some(t), .. } => {
                let lower = t.to_lowercase();
                (lower.contains('<') && lower.contains('>'))
                    || lower.contains("<html")
                    || lower.contains("<body")
                    || lower.contains("<h1")
                    || lower.contains("<div")
                    || lower.contains("<script")
                    || lower.contains("<span")
                    || lower.contains("<p")
                    || lower.contains("<a")
            }
            Expr::FString { parts, .. } => parts.iter().any(|p| match p {
                FStringPart::Literal(t) => {
                    let lower = t.to_lowercase();
                    (lower.contains('<') && lower.contains('>'))
                        || lower.contains("<html")
                        || lower.contains("<body")
                        || lower.contains("<h1")
                        || lower.contains("<div")
                        || lower.contains("<script")
                        || lower.contains("<span")
                        || lower.contains("<p")
                        || lower.contains("<a")
                }
                _ => false,
            }),
            Expr::BinOp {
                left, right, op, ..
            } if op == "+" => contains_html_markers(left) || contains_html_markers(right),
            _ => false,
        }
    }
    match expr {
        Expr::FString { .. } => contains_html_markers(expr),
        Expr::BinOp { op, .. } if op == "+" => contains_html_markers(expr),
        _ => false,
    }
}

fn is_write_mode_open(args: &[Expr]) -> bool {
    if args.len() < 2 {
        // open(path) defaults to "r" (read mode)
        return false;
    }
    match &args[1] {
        Expr::Literal { text: Some(t), .. } => {
            let t = t.trim_matches('\'').trim_matches('"');
            t.contains('w') || t.contains('a') || t.contains('+') || t.contains('x')
        }
        _ => true,
    }
}

fn is_cwe_434_upload_open(
    args: &[Expr],
    func_name: &str,
    tainted: &Tainted,
    ctx: &mut Ctx,
) -> bool {
    if !is_write_mode_open(args) {
        return false;
    }
    let Some(arg0) = args.first() else {
        return false;
    };
    if let Expr::BinOp { right, op, .. } = arg0
        && op == "+"
        && eval_taint(right, tainted, ctx).is_none()
    {
        return false;
    }
    let lower_func = func_name.to_lowercase();
    lower_func.contains("upload")
        || lower_func.contains("store")
        || lower_func.contains("disk")
        || tainted
            .keys()
            .any(|k| k.contains("filename") || k.contains("upload"))
}

fn source_is_any_parameter(rules: &RuleSet, cwe_id: &str) -> bool {
    rules
        .for_kind(cwe_id, Kind::Source)
        .any(|r| matches!(&r.pattern, Pattern::Parameter { .. }))
}

fn sink_is_return_value(rules: &RuleSet, cwe_id: &str) -> bool {
    rules.sinks().any(|r| {
        r.cwe_id == cwe_id && matches!(r.pattern, Pattern::ReturnValue { return_value: true })
    })
}

fn sink_is_list_repetition(rules: &RuleSet, cwe_id: &str) -> bool {
    rules.sinks().any(|r| {
        r.cwe_id == cwe_id
            && matches!(
                r.pattern,
                Pattern::ListRepetition {
                    list_repetition: true
                }
            )
    })
}

fn is_scalar_neutralizing_call(name: &str, cwe_id: &str) -> bool {
    match cwe_id {
        "CWE-089" | "CWE-078" | "CWE-079" | "CWE-022" | "CWE-094" | "CWE-502" | "CWE-918"
        | "CWE-434" => matches!(
            name,
            "int"
                | "float"
                | "bool"
                | "len"
                | "ord"
                | "abs"
                | "round"
                | "sizeof"
                | "uuid.UUID"
                | "UUID"
                | "math.floor"
                | "math.ceil"
        ),
        _ => false,
    }
}

/// Recognizes a Python `argparse` result call — `parser.parse_args(...)` (any receiver name) or
/// a bare `parse_args(...)` — as a CLI-argument-parser taint source (Phase 23, Task 5, design
/// spec 3.5). Deliberately name-only (not import-tracked): every real-world use of this method
/// name is `argparse.ArgumentParser.parse_args`, and false-positiving on an unrelated method that
/// happens to share the name is an acceptable, bounded precision trade-off (the same kind this
/// engine already makes for e.g. `is_scalar_neutralizing_call`'s bare-name matching).
fn is_cli_arg_parser_source_call(name: &str) -> bool {
    name == "parse_args" || name.ends_with(".parse_args")
}

/// Recognizes a Go `cobra` flag-binding call — `cmd.Flags().StringVar(&name, ...)` /
/// `.IntVar`/`.BoolVar`/`.Float64Var`/... under `.Flags()`/`.PersistentFlags()` (any receiver
/// variable name) — and seeds the bound variable (the call's first argument; `ir::golang::
/// parse_go_expr`'s `unary_expression` handling already unwraps `&name` to a bare `Expr::Name`)
/// as a fresh pseudo-source (Phase 23, Task 5, design spec 3.5): cobra populates that variable
/// with untrusted CLI input as a side effect of this call, the Go analog of argparse's
/// `.parse_args()` return value above. Hooked into `walk_block`'s `Stmt::ExprStmt` handling
/// (cobra's `*Var` binders are always used as a bare void-call statement, never an assignment
/// value or return expression) — mutates `tainted` directly, the same "statement observed ->
/// tracked state updated" shape `maybe_chain_receiver_call` already uses for a receiver method
/// call, not a new kind of hook.
fn maybe_bind_cli_flag_var(expr: &Expr, line: usize, tainted: &mut Tainted, ctx: &mut Ctx) {
    let Expr::Call {
        target: CallTarget::MethodOnExpr { object, attr },
        args,
        ..
    } = expr
    else {
        return;
    };
    if !attr.ends_with("Var") {
        return;
    }
    let Expr::Call {
        target: CallTarget::Dotted(obj_name),
        ..
    } = &**object
    else {
        return;
    };
    if !(obj_name.ends_with(".Flags")
        || obj_name == "Flags"
        || obj_name.ends_with(".PersistentFlags")
        || obj_name == "PersistentFlags")
    {
        return;
    }
    let Some(Expr::Name { name: var_name, .. }) = args.first() else {
        return;
    };
    if tainted.contains_key(var_name) {
        return;
    }
    let node = ctx.dfg.record(
        None,
        line,
        ctx.func_name.to_string(),
        ctx.file.to_path_buf(),
        format!("source: CLI flag binding '{var_name}'"),
    );
    tainted.insert(
        var_name.clone(),
        TaintValue {
            node,
            params: BTreeSet::from([var_name.clone()]),
        },
    );
}

/// Whether `expr` is currently tainted, and if so, its DFG node (used as the path's predecessor
/// when a sink fires or a new propagation step is recorded) plus the set of this function's own
/// parameters that contributed (research.md #4). Deliberately does **not** treat
/// `Expr::Collection` as tainted just because one of its elements is — see the module doc.
///
/// Phase 2 (research.md #1-2): for a call that resolves to a same-file function with a known
/// `FunctionSummary`, this *replaces* the conservative default below with a precise
/// composition — the call's result is tainted only if the summary says a tainted argument's
/// parameter actually reaches the return value, fixing the false positive the old default
/// caused whenever the callee sanitized its input (FR-003).
fn eval_taint(expr: &Expr, tainted: &Tainted, ctx: &mut Ctx) -> Option<TaintValue> {
    match expr {
        Expr::Name { name, .. } => {
            if let Some(tv) = tainted.get(name) {
                Some(tv.clone())
            } else {
                let base = name.split('.').next().unwrap_or(name);
                tainted.get(base).cloned()
            }
        }
        Expr::BinOp { left, right, .. } => {
            let l = eval_taint(left, tainted, ctx);
            let r = eval_taint(right, tainted, ctx);
            match (l, r) {
                (Some(mut lv), Some(rv)) => {
                    lv.params.extend(rv.params);
                    Some(lv)
                }
                (Some(lv), None) => Some(lv),
                (None, Some(rv)) => Some(rv),
                (None, None) => None,
            }
        }
        Expr::FString { parts, .. } => {
            let mut result: Option<TaintValue> = None;
            for p in parts {
                if let FStringPart::Interpolation(e) = p
                    && let Some(tv) = eval_taint(e, tainted, ctx)
                {
                    match &mut result {
                        Some(acc) => acc.params.extend(tv.params),
                        None => result = Some(tv),
                    }
                }
            }
            result
        }
        Expr::Collection { .. } => None,
        Expr::Dict { entries, .. } => {
            let mut result: Option<TaintValue> = None;
            for (_, val) in entries {
                if let Some(tv) = eval_taint(val, tainted, ctx) {
                    match &mut result {
                        Some(acc) => acc.params.extend(tv.params),
                        None => result = Some(tv),
                    }
                }
            }
            result
        }
        Expr::Subscript {
            value, subscript, ..
        } => {
            if let Expr::Name { name: base_var, .. } = &**value
                && let Expr::Literal {
                    text: Some(key_str),
                    ..
                } = &**subscript
            {
                let key1 = format!("{base_var}[\"{key_str}\"]");
                let key2 = format!("{base_var}['{key_str}']");
                if let Some(tv) = tainted.get(&key1).or_else(|| tainted.get(&key2)) {
                    return Some(tv.clone());
                }
                if tainted
                    .keys()
                    .any(|k| k.starts_with(&format!("{base_var}[")))
                {
                    return None;
                }
            }
            if let Some(tv) = eval_taint(value, tainted, ctx) {
                return Some(tv);
            }
            eval_taint(subscript, tainted, ctx)
        }
        Expr::Call {
            target, args, line, ..
        } => {
            if let Some(name) = call_dotted_name(target) {
                if is_scalar_neutralizing_call(name, ctx.cwe_id) {
                    return None;
                }
                if ctx
                    .rules
                    .sanitizers_for(ctx.cwe_id)
                    .any(|r| pattern_call_matches(&r.pattern, name))
                {
                    return None;
                }
                // Phase 23, Task 5 (design spec 3.5, recall bottleneck #5 "Non-Standard
                // Entrypoint Sourcing"): a CLI argument parser's own `.parse_args()` call result
                // is untrusted external input (Python's `argparse`) — recognized as a fresh
                // taint source right at the point of the call, the same well-known-external-
                // input role entry-time parameter seeding plays for a bare parameter above, just
                // extended to this specific call shape: an `ArgumentParser`'s result is only
                // known *after* a mid-body call, unlike a parameter that's tainted from function
                // entry. `args = parser.parse_args()` then taints `args` (and, via `eval_taint`'s
                // own `Expr::Name` base-name fallback above, every `args.<flag>` attribute read)
                // through the ordinary `Stmt::Assign` path — no extra plumbing needed beyond
                // recognizing the call itself here.
                if is_cli_arg_parser_source_call(name) {
                    let node = ctx.dfg.record(
                        None,
                        *line,
                        ctx.func_name.to_string(),
                        ctx.file.to_path_buf(),
                        format!("source: CLI argument parser '{name}'"),
                    );
                    return Some(TaintValue {
                        node,
                        params: BTreeSet::from([name.to_string()]),
                    });
                }
            }

            if let (Some(fi), Some(sums)) = (ctx.function_index, ctx.summaries)
                && let Some((callee_file, name, callee, effective_args)) = resolve_call(
                    target,
                    args,
                    ctx.file,
                    fi,
                    ctx.naming_env,
                    ctx.contracts,
                    Some(&ctx.rules.custom_dispatch_methods),
                    Some(&ctx.rules.custom_queue_methods),
                )
            {
                let call_site = CallSite {
                    caller_function: ctx.func_name.to_string(),
                    callee_function: name,
                    line: *line,
                };
                let cwe_id = ctx.cwe_id.to_string();

                // Phase 12 / Wave 3: Context-sensitive constant flag evaluation
                let has_bool_const = effective_args.iter().any(|a| {
                    matches!(
                        a,
                        Expr::Literal {
                            text: Some(t),
                            ..
                        } if t == "True" || t == "False"
                    )
                });
                if has_bool_const {
                    let mut local_tainted: Tainted = HashMap::new();
                    let mut local_constants: HashMap<String, bool> = HashMap::new();
                    let param_offset = if callee.is_servicer_method { 1 } else { 0 };
                    for (arg_expr, param_name) in effective_args
                        .iter()
                        .zip(callee.parameters.iter().skip(param_offset))
                    {
                        if let Some(tv) = eval_taint(arg_expr, tainted, ctx) {
                            local_tainted.insert(param_name.clone(), tv);
                        }
                        if let Expr::Literal { text: Some(t), .. } = arg_expr {
                            if t == "True" {
                                local_constants.insert(param_name.clone(), true);
                            } else if t == "False" {
                                local_constants.insert(param_name.clone(), false);
                            }
                        }
                    }
                    let (_term, ret) = walk_specialized_block(
                        &callee.body,
                        &mut local_tainted,
                        &local_constants,
                        ctx,
                    );
                    ret.as_ref()?;
                }

                let Some(summary) =
                    sums.get(&(callee_file, call_site.callee_function.clone(), cwe_id))
                else {
                    // Same-file resolved but no summary (e.g. a coverage gap for that
                    // function) — fall through to the unchanged conservative default below.
                    return conservative_call_default(target, args, tainted, ctx);
                };
                let mut combined_params: BTreeSet<String> = BTreeSet::new();
                let mut prefix: Option<NodeIndex> = None;
                let mut template: Option<Vec<CodeFlowStep>> = None;
                let param_offset = if callee.is_servicer_method { 1 } else { 0 };
                for (arg_expr, param_name) in effective_args
                    .iter()
                    .zip(callee.parameters.iter().skip(param_offset))
                {
                    if let Some(tv) = eval_taint(arg_expr, tainted, ctx)
                        && summary.reaches_return(param_name)
                    {
                        combined_params.extend(tv.params.clone());
                        if prefix.is_none() {
                            prefix = Some(tv.node);
                        }
                        if template.is_none() {
                            template = summary.param_return_path.get(param_name).cloned();
                        }
                    }
                }
                if let Some(prefix_node) = prefix {
                    let node = ctx.dfg.record_with_splice(
                        Some(prefix_node),
                        call_site.line,
                        call_site.caller_function.clone(),
                        ctx.file.to_path_buf(),
                        format!(
                            "propagator: return of call to '{}'",
                            call_site.callee_function
                        ),
                        template.unwrap_or_default(),
                    );
                    return Some(TaintValue {
                        node,
                        params: combined_params,
                    });
                }
                if callee.parameters.is_empty() && !summary.param_return_path.is_empty() {
                    for (src_name, path_tpl) in &summary.param_return_path {
                        combined_params.insert(src_name.clone());
                        if template.is_none() {
                            template = Some(path_tpl.clone());
                        }
                    }
                    let node = ctx.dfg.record_with_splice(
                        None,
                        call_site.line,
                        call_site.caller_function.clone(),
                        ctx.file.to_path_buf(),
                        format!(
                            "propagator: return of call to '{}'",
                            call_site.callee_function
                        ),
                        template.unwrap_or_default(),
                    );
                    return Some(TaintValue {
                        node,
                        params: combined_params,
                    });
                }
                return None;
            }

            conservative_call_default(target, args, tainted, ctx)
        }
        Expr::Literal { .. } | Expr::Other { .. } => None,
    }
}

fn walk_specialized_block(
    stmts: &[Stmt],
    tainted: &mut Tainted,
    constants: &HashMap<String, bool>,
    ctx: &mut Ctx,
) -> (bool, Option<TaintValue>) {
    for stmt in stmts {
        match stmt {
            Stmt::Assign {
                target,
                value,
                line,
            } => {
                check_sinks_in_expr(value, tainted, ctx);
                if let Expr::Literal { text: Some(t), .. } = value
                    && t == "True"
                {
                    let _ = constants;
                }
                if let Some(tv) = eval_taint(value, tainted, ctx) {
                    let node = ctx.dfg.record(
                        Some(tv.node),
                        *line,
                        ctx.func_name.to_string(),
                        ctx.file.to_path_buf(),
                        format!("assignment: to '{target}'"),
                    );
                    tainted.insert(
                        target.clone(),
                        TaintValue {
                            node,
                            params: tv.params,
                        },
                    );
                } else {
                    tainted.remove(target);
                }
            }
            Stmt::ExprStmt { expr, .. } => {
                check_sinks_in_expr(expr, tainted, ctx);
            }
            Stmt::Return {
                value: Some(expr), ..
            } => {
                check_sinks_in_expr(expr, tainted, ctx);
                let tv = eval_taint(expr, tainted, ctx);
                return (true, tv);
            }
            Stmt::Return { value: None, .. } | Stmt::Raise { .. } => return (true, None),
            Stmt::If {
                cond,
                cond_identifiers: _,
                then_branch,
                else_branch,
                ..
            } => {
                let mut is_true_branch: Option<bool> = None;
                if let Expr::Name { name, .. } = cond
                    && let Some(&b) = constants.get(name)
                {
                    is_true_branch = Some(b);
                }
                match is_true_branch {
                    Some(true) => {
                        let (term, ret) =
                            walk_specialized_block(then_branch, tainted, constants, ctx);
                        if term {
                            return (true, ret);
                        }
                    }
                    Some(false) => {
                        let (term, ret) =
                            walk_specialized_block(else_branch, tainted, constants, ctx);
                        if term {
                            return (true, ret);
                        }
                    }
                    None => {
                        let mut then_state = tainted.clone();
                        let (t_term, t_ret) =
                            walk_specialized_block(then_branch, &mut then_state, constants, ctx);
                        let mut else_state = tainted.clone();
                        let (e_term, e_ret) =
                            walk_specialized_block(else_branch, &mut else_state, constants, ctx);
                        match (t_term, e_term) {
                            (true, true) => return (true, t_ret.or(e_ret)),
                            (true, false) => *tainted = else_state,
                            (false, true) => *tainted = then_state,
                            (false, false) => *tainted = union_tainted(&then_state, &else_state),
                        }
                    }
                }
            }
            _ => {}
        }
    }
    (false, None)
}

/// Phase 1's original behavior for a call that isn't a recognized sanitizer and doesn't resolve
/// to a same-file function with a known summary: conservatively assume the result is tainted if
/// any argument or method object is (documented emergent behavior, module doc above) — unchanged by Phase 2.
fn conservative_call_default(
    target: &CallTarget,
    args: &[Expr],
    tainted: &Tainted,
    ctx: &mut Ctx,
) -> Option<TaintValue> {
    let mut result: Option<TaintValue> = None;
    if let CallTarget::MethodOnExpr { object, .. } = target
        && let Some(tv) = eval_taint(object, tainted, ctx)
    {
        result = Some(tv);
    }
    if let CallTarget::Dotted(dotted) = target {
        if let Some(tv) = tainted.get(dotted) {
            result = Some(tv.clone());
        } else {
            let base = dotted.split('.').next().unwrap_or(dotted);
            if let Some(tv) = tainted.get(base) {
                result = Some(tv.clone());
            }
        }
    }
    for a in args {
        if let Some(tv) = eval_taint(a, tainted, ctx) {
            match &mut result {
                Some(acc) => acc.params.extend(tv.params),
                None => result = Some(tv),
            }
        }
    }
    result
}

/// Recursively checks `expr` (and its sub-expressions) against every sink rule for the active
/// CWE, emitting a finding for each match whose relevant argument/operand is tainted. Each
/// expression already carries its own line (`Expr::line`), so this needs no separate `line`
/// parameter threaded through the recursion.
///
/// Phase 2 (research.md #1-2, FR-001): also composes a same-file resolved call whose summary
/// says a tainted argument reaches an internal sink — producing a cross-function finding whose
/// path splices the caller's prefix, the crossing call step, and the callee's own stored sink
/// path template (research.md #5).
fn check_sinks_in_expr(expr: &Expr, tainted: &Tainted, ctx: &mut Ctx) {
    match expr {
        Expr::Call {
            target,
            args,
            keyword_args,
            line: call_line,
        } => {
            // Skip for a return-value-shaped sink (CWE-079): there, "reaches a sink" and
            // "reaches the return value" are the *same* fact (the return statement itself is
            // the sink) — composing it here would wrongly manufacture a new sink hit at every
            // call site just because the callee's return is tainted, even when the caller does
            // nothing CWE-079-relevant with it. `eval_taint`'s return-value composition already
            // propagates that taint correctly (transitively, via `param_return_path`) to
            // wherever the *caller* itself eventually does something with it.
            if !sink_is_return_value(ctx.rules, ctx.cwe_id)
                && let (Some(fi), Some(sums)) = (ctx.function_index, ctx.summaries)
                && let Some((callee_file, name, callee, effective_args)) = resolve_call(
                    target,
                    args,
                    ctx.file,
                    fi,
                    ctx.naming_env,
                    ctx.contracts,
                    Some(&ctx.rules.custom_dispatch_methods),
                    Some(&ctx.rules.custom_queue_methods),
                )
            {
                let call_site = CallSite {
                    caller_function: ctx.func_name.to_string(),
                    callee_function: name,
                    line: *call_line,
                };
                let cwe_id = ctx.cwe_id.to_string();
                if let Some(summary) =
                    sums.get(&(callee_file, call_site.callee_function.clone(), cwe_id))
                {
                    let param_offset = if callee.is_servicer_method { 1 } else { 0 };
                    for (arg_expr, param_name) in effective_args
                        .iter()
                        .zip(callee.parameters.iter().skip(param_offset))
                    {
                        let Some(tv) = eval_taint(arg_expr, tainted, ctx) else {
                            continue;
                        };
                        let Some(sink_paths) = summary.param_sink_paths.get(param_name) else {
                            continue;
                        };
                        for template in sink_paths.clone() {
                            let mut code_flow = ctx.dfg.path_to(tv.node);
                            code_flow.push(CodeFlowStep {
                                line: call_site.line,
                                message: format!(
                                    "propagator: call to '{}'",
                                    call_site.callee_function
                                ),
                                function: call_site.caller_function.clone(),
                                file: ctx.file.to_path_buf(),
                            });
                            let message = template
                                .last()
                                .map(|s| {
                                    s.message
                                        .strip_prefix("sink: ")
                                        .unwrap_or(&s.message)
                                        .to_string()
                                })
                                .unwrap_or_default();
                            code_flow.extend(template);
                            record_hit_and_finding(ctx, tv.params.clone(), code_flow, message);
                        }
                    }
                }
            }

            let call_name = match target {
                CallTarget::Name(name) | CallTarget::Dotted(name) => Some(name.as_str()),
                CallTarget::MethodOnExpr { attr, .. } => Some(attr.as_str()),
            };
            if let Some(name) = call_name {
                let matched_sink = ctx
                    .rules
                    .sinks()
                    .find(|r| {
                        r.cwe_id == ctx.cwe_id
                            && (pattern_matches_call(&r.pattern, name, keyword_args)
                                || match target {
                                    CallTarget::MethodOnExpr { object, attr } => {
                                        if let Expr::Name { name: obj_name, .. } = object.as_ref() {
                                            let full = format!("{obj_name}.{attr}");
                                            pattern_matches_call(&r.pattern, &full, keyword_args)
                                        } else {
                                            false
                                        }
                                    }
                                    _ => false,
                                })
                    })
                    .cloned();
                let tainted_arg = if sink_taints_first_argument_only(ctx.cwe_id, name) {
                    args.first().and_then(|a| eval_taint(a, tainted, ctx))
                } else {
                    args.iter().find_map(|a| eval_taint(a, tainted, ctx))
                };
                let is_archive_extraction = matches!(name, "extractall" | "extract")
                    || name.ends_with(".extractall")
                    || name.ends_with(".extract");
                let has_safe_filter = is_archive_extraction
                    && keyword_args
                        .iter()
                        .any(|(k, v)| k == "filter" && (v.contains("data") || v.contains("tar")));
                if let Some(sink) = matched_sink
                    && let Some(tv) = tainted_arg
                    && (ctx.cwe_id != "CWE-434"
                        || name != "open"
                        || is_cwe_434_upload_open(args, ctx.func_name, tainted, ctx))
                    && (ctx.cwe_id != "CWE-022" || name != "open" || !is_write_mode_open(args))
                    && (ctx.cwe_id != "CWE-022" || !has_safe_filter)
                {
                    emit_finding(ctx, tv, *call_line, sink.description.clone());
                }
            }
            if let CallTarget::MethodOnExpr { object, .. } = target {
                check_sinks_in_expr(object, tainted, ctx);
            }
            for a in args {
                check_sinks_in_expr(a, tainted, ctx);
            }
        }
        Expr::BinOp {
            left,
            right,
            op,
            line: bl,
        } => {
            if op == "*"
                && sink_is_list_repetition(ctx.rules, ctx.cwe_id)
                && let Some(tv) = list_repetition_operand(left, right, tainted, ctx)
            {
                let desc = ctx
                    .rules
                    .sinks()
                    .find(|r| {
                        r.cwe_id == ctx.cwe_id
                            && matches!(
                                r.pattern,
                                Pattern::ListRepetition {
                                    list_repetition: true
                                }
                            )
                    })
                    .map(|r| r.description.clone())
                    .unwrap_or_default();
                emit_finding(ctx, tv, *bl, desc);
            }
            check_sinks_in_expr(left, tainted, ctx);
            check_sinks_in_expr(right, tainted, ctx);
        }
        Expr::FString { parts, .. } => {
            for p in parts {
                if let FStringPart::Interpolation(e) = p {
                    check_sinks_in_expr(e, tainted, ctx);
                }
            }
        }
        Expr::Collection { elements, .. } => {
            for e in elements {
                check_sinks_in_expr(e, tainted, ctx);
            }
        }
        Expr::Dict { entries, .. } => {
            for (k, v) in entries {
                check_sinks_in_expr(k, tainted, ctx);
                check_sinks_in_expr(v, tainted, ctx);
            }
        }
        Expr::Subscript {
            value, subscript, ..
        } => {
            check_sinks_in_expr(value, tainted, ctx);
            check_sinks_in_expr(subscript, tainted, ctx);
        }
        Expr::Name { .. } | Expr::Literal { .. } | Expr::Other { .. } => {}
    }
}

/// CWE-020's sink shape: `[<literal>] * <count>` — matches only when one operand is a
/// collection literal (the thing being repeated) and returns the *other* operand's taint.
fn list_repetition_operand(
    left: &Expr,
    right: &Expr,
    tainted: &Tainted,
    ctx: &mut Ctx,
) -> Option<TaintValue> {
    match (left, right) {
        (Expr::Collection { .. }, other) => eval_taint(other, tainted, ctx),
        (other, Expr::Collection { .. }) => eval_taint(other, tainted, ctx),
        _ => None,
    }
}

fn emit_finding(ctx: &mut Ctx, pred: TaintValue, line: usize, sink_description: String) {
    let sink_node = ctx.dfg.record(
        Some(pred.node),
        line,
        ctx.func_name.to_string(),
        ctx.file.to_path_buf(),
        format!("sink: {sink_description}"),
    );
    let code_flow = ctx.dfg.path_to(sink_node);
    record_hit_and_finding(ctx, pred.params, code_flow, sink_description);
}

/// Pushes both the real `Finding` (Phase 1's original output, unaffected in shape) and the
/// per-parameter `SinkHit` record `engine::summary` needs to build a `FunctionSummary`
/// (research.md #4) — one shared helper so every sink discovery path (rule-matched, list
/// repetition, return-value, and Phase 2's composed same-file calls) stays consistent.
fn record_hit_and_finding(
    ctx: &mut Ctx,
    params: BTreeSet<String>,
    code_flow: Vec<CodeFlowStep>,
    message: String,
) {
    if !ctx.func_name.starts_with('_') {
        ctx.findings.push(Finding {
            cwe_id: ctx.cwe_id.to_string(),
            message: message.clone(),
            file: ctx.file.to_path_buf(),
            function: ctx.func_name.to_string(),
            code_flow: code_flow.clone(),
            level: "error",
        });
    }
    ctx.hits.push(SinkHit {
        params,
        path: code_flow,
    });
}

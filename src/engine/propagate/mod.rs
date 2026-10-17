//! The generic intraprocedural and interprocedural taint-propagation engine (`MOD-01`),
//! decomposed into cohesive submodules around [`WorldIndex`]:
//! - [`context`]: [`WorldIndex`], [`AnalysisContext`], [`Ctx`], [`ReceiverState`], [`SinkHit`], [`ReturnHit`], and index type aliases
//! - [`schema`]: [`build_class_index`], [`build_class_schema_index`], recursive DTO field unpacking, and receiver field scanners
//! - [`receiver`]: Constructor binding, receiver method resolution, and CHA fan-out method chaining
//! - [`stmt`]: Statement block walker, destructuring/`ForEach` pattern binding, branch guard sanitization, and specialized block walking
//! - [`expr`]: Expression taint evaluation, summary return composition, scalar neutralization, and CLI flag source seeding
//! - [`sinks`]: Sink expression checking, call resolution, CWE-specific sink guards, and finding/hit emission

pub mod context;
pub mod expr;
pub mod receiver;
pub mod schema;
pub mod sinks;
pub mod stmt;

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use crate::contracts::ApiContract;
use crate::ir::FunctionIr;
use crate::ir::dfg::Dfg;
use crate::rules::{Kind, Pattern, RuleSet};

use super::naming::{ClassHierarchyIndex, NamingEnvironment};

pub use super::model::Finding;
pub use context::*;
pub(crate) use schema::receiver_field_name;
pub use schema::{build_class_index, build_class_schema_index};

use context::{Ctx, ReceiverState, TaintValue, Tainted};
use expr::source_is_any_parameter;
use schema::{collect_dto_field_names, collect_receiver_field_names};
use stmt::walk_block;

/// Analyzes `func` against all active CWEs in `world.rules` using the interprocedural indices
/// bundled in `world` (`MOD-01`).
pub fn analyze_function_with_world(
    file: &Path,
    func: &FunctionIr,
    world: &WorldIndex<'_>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for cwe_id in world.rules.active_cwes() {
        let (f, _hits, _return_hits, _field_mutation_paths) =
            analyze_for_cwe(file, func, cwe_id, world);
        findings.extend(f);
    }
    findings
}

/// Propagates taint across every function in `file` using the interprocedural indices bundled in
/// `world` (`MOD-01`).
pub fn propagate_taint_with_world(
    file: &FileIr,
    world: &WorldIndex<'_>,
) -> Result<Vec<Finding>, crate::engine::ScanError> {
    let mut findings = Vec::new();
    for func in &file.functions {
        findings.extend(analyze_function_with_world(&file.path, func, world));
    }
    Ok(findings)
}

/// Standalone intraprocedural entrypoint: propagates taint across every function in `file` using
/// only `rules` (all interprocedural indices `None`).
pub fn propagate_taint(
    file: &FileIr,
    rules: &RuleSet,
) -> Result<Vec<Finding>, crate::engine::ScanError> {
    let world = WorldIndex::new(rules);
    propagate_taint_with_world(file, &world)
}

/// Backwards-compatible wrapper that constructs a [`WorldIndex`] from explicit optional index
/// references and delegates to [`propagate_taint_with_world`].
#[allow(clippy::too_many_arguments)]
pub fn propagate_taint_with_index(
    file: &FileIr,
    rules: &RuleSet,
    function_index: Option<&FunctionIndex>,
    summaries: Option<&SummaryTable>,
    naming_env: Option<&NamingEnvironment>,
    contracts: Option<&[ApiContract]>,
    class_index: Option<&ClassIndex>,
    class_hierarchy: Option<&ClassHierarchyIndex>,
    class_schemas: Option<&ClassSchemaIndex>,
) -> Result<Vec<Finding>, crate::engine::ScanError> {
    let world = WorldIndex {
        rules,
        function_index,
        summaries,
        call_graph: None,
        naming: naming_env,
        contracts,
        class_hierarchy,
        class_index,
        class_schemas,
        export_map: None,
        route_index: None,
        decorators: None,
    };
    propagate_taint_with_world(file, &world)
}

/// Backwards-compatible per-function entrypoint that constructs a [`WorldIndex`] from explicit
/// optional index references and delegates to [`analyze_function_with_world`].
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
    let world = WorldIndex {
        rules,
        function_index,
        summaries,
        call_graph: None,
        naming: naming_env,
        contracts,
        class_hierarchy,
        class_index,
        class_schemas,
        export_map: None,
        route_index: None,
        decorators: None,
    };
    analyze_function_with_world(file, func, &world)
}

/// Walks `func` once for `cwe_id` to collect the raw per-parameter and per-field facts a
/// `FunctionSummary` is built from (`engine::summary`).
pub(crate) fn collect_summary_facts(
    file: &Path,
    func: &FunctionIr,
    cwe_id: &str,
    world: &WorldIndex<'_>,
) -> (Vec<SinkHit>, Vec<ReturnHit>, FieldMutationPaths) {
    let (_findings, hits, return_hits, field_mutation_paths) =
        analyze_for_cwe(file, func, cwe_id, world);
    (hits, return_hits, field_mutation_paths)
}

fn analyze_for_cwe(
    file: &Path,
    func: &FunctionIr,
    cwe_id: &str,
    world: &WorldIndex<'_>,
) -> (
    Vec<Finding>,
    Vec<SinkHit>,
    Vec<ReturnHit>,
    FieldMutationPaths,
) {
    let rules = world.rules;
    let mut dfg = Dfg::new();
    let mut tainted: Tainted = HashMap::new();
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

    let known_classes: Option<&BTreeSet<String>> =
        world.class_index.and_then(|ci| ci.get(file));
    let interface_impls: Option<&HashMap<String, BTreeSet<String>>> =
        world.class_hierarchy.and_then(|chi| chi.get(file));

    let file_schemas: Option<&ClassFieldSchema> =
        world.class_schemas.and_then(|cs| cs.get(file));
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
        world,
        cwe_id,
        file,
        func_name: &func.name,
        findings: &mut findings,
        hits: &mut hits,
        return_hits: &mut return_hits,
        known_classes,
        receiver_state: HashMap::new(),
    };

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

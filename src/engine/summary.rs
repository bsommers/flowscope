//! Intra-file interprocedural composition (Phase 2, `specs/004-intrafile-function-summaries`):
//! builds a same-file call graph, computes per-function, per-CWE `FunctionSummary`s to a fixed
//! point (research.md #3), and persists them via `engine::cache` so taint flows spanning a chain
//! of same-file calls, of any depth, are detected with the same precision Phase 1 applies within
//! one function.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use petgraph::algo::tarjan_scc;
use petgraph::graph::DiGraph;

use crate::contracts::ApiContract;
use crate::ir::{CallTarget, Expr, FStringPart, FunctionIr, SourceFile, Stmt};
use crate::rules::RuleSet;

use super::cache;
use super::model::{CoverageGapFinding, FunctionSummary};
use super::naming::{self, NamingEnvironment};
use super::propagate::{FunctionIndex, SummaryTable, WorldIndex, collect_summary_facts};
use super::services;
use super::tasks;

/// Defensive resource-budget safety valve (research.md #3, FR-006): summary computation over a
/// same-file call graph is provably terminating — a monotonic, two-point-per-fact lattice over a
/// finite, same-file function set converges within a bound proportional to the function count —
/// so this is sized generously above any real or held-out sample, expected to essentially never
/// trigger on real code, but explicit and reported (never a silent skip) if it ever is hit.
pub const DEFAULT_WORK_BUDGET: usize = 100_000;

/// Maximum fixed-point iterations for a cyclic (self-recursive or mutually recursive) SCC.
pub const MAX_RECURSION_DEPTH: usize = 16;

pub type SummaryMap = HashMap<String, FunctionSummary>;

pub struct SummaryComputation {
    pub summaries: SummaryTable,
    pub coverage_gaps: Vec<CoverageGapFinding>,
    /// How many (function, CWE) summaries were reused from the persisted cache vs. actually
    /// recomputed this run (FR-010, SC-004) — observable via `FLOWSCOPE_DEBUG_CACHE`
    /// (`src/cli/mod.rs`), so incremental reuse is verifiable end-to-end, not just by internal
    /// unit test.
    pub reused_from_cache: usize,
    pub computed_fresh: usize,
}

/// Computes every scanned function's `FunctionSummary`, across every file in `files`, for every
/// in-scope CWE, to a fixed point (research.md #3) — so a call chain of any depth, same-file or
/// cross-file (Phase 3, `specs/005-cross-file-interprocedural-taint`, research.md #4-5), including
/// direct or mutual recursion (FR-005), is composed correctly. Consults and updates the persisted
/// cache (`cache_dir`; FR-010; `contracts/summary-cache-schema.md`).
#[allow(dead_code)]
pub fn compute_summaries(
    files: &[SourceFile],
    naming_env: &NamingEnvironment,
    rules: &RuleSet,
    cache_dir: &Path,
) -> SummaryComputation {
    compute_summaries_with_budget(
        files,
        naming_env,
        rules,
        cache_dir,
        DEFAULT_WORK_BUDGET,
        None,
    )
}

/// Same as `compute_summaries`, but with an injectable work budget — used by tests to reliably
/// exercise the coverage-gap path (`contracts/coverage-gap-output.md`) without needing an
/// impractically large fixture to exceed the real, deliberately generous `WORK_BUDGET`.
pub fn compute_summaries_with_budget(
    files: &[SourceFile],
    naming_env: &NamingEnvironment,
    rules: &RuleSet,
    cache_dir: &Path,
    work_budget: usize,
    contracts: Option<&[ApiContract]>,
) -> SummaryComputation {
    let mut persisted = cache::load(cache_dir);
    let computation = compute_summaries_in_memory(
        files,
        naming_env,
        rules,
        &mut persisted,
        work_budget,
        contracts,
    );
    cache::save(cache_dir, &computation.summaries);
    computation
}

/// Computes `FunctionSummary` entries to a fixed point using an in-memory `SummaryMap` without
/// performing any filesystem reads or writes. Used by interactive callers (such as `LspHandler`)
/// to avoid disk I/O contention while still reusing cached function summaries across keystrokes.
pub fn compute_summaries_in_memory(
    files: &[SourceFile],
    naming_env: &NamingEnvironment,
    rules: &RuleSet,
    cache_map: &mut SummaryMap,
    work_budget: usize,
    contracts: Option<&[ApiContract]>,
) -> SummaryComputation {
    let function_index: FunctionIndex = files
        .iter()
        .flat_map(|sf| {
            sf.functions
                .iter()
                .map(move |f| ((sf.path.clone(), f.name.clone()), f))
        })
        .collect();
    // Phase 23 (design spec 3.2): built once per scan alongside `function_index` — reused across
    // every (function, CWE, fixed-point round) below rather than recomputed per function (review
    // finding #4: a per-function linear scan over `function_index` would cost O(total scanned
    // functions) *per function*, a latent perf risk against the plan's binding `<25ms` full-scan
    // budget on a larger codebase).
    let class_index = super::propagate::build_class_index(&function_index);
    // Phase 23, Task 4 (design spec 3.4): built once per scan, alongside `class_index` itself,
    // from `files` (not `function_index`) — it needs each file's own `SourceFile::interfaces`
    // too, which isn't part of `FunctionIndex`'s shape.
    let class_hierarchy_index = naming::build_class_hierarchy_index(files);
    // Phase 23, Task 5 (design spec 3.5): built once per scan, alongside `class_index`/
    // `class_hierarchy_index` — see `super::propagate::build_class_schema_index` for the full
    // rationale.
    let class_schema_index = super::propagate::build_class_schema_index(files);
    // Every (file, function) pair across the whole scanned set (research.md #4) — was one file's
    // bare names in Phase 2.
    let all_functions: Vec<(PathBuf, String)> = files
        .iter()
        .flat_map(|sf| {
            sf.functions
                .iter()
                .map(move |f| (sf.path.clone(), f.name.clone()))
        })
        .collect();

    // Precompute structural hashes and resolvable call edges once per scan before the CWE loop,
    // and build the call graph for Tarjan SCC bottom-up topological traversal (PERF-01).
    let mut func_hashes: HashMap<(PathBuf, String), u64> =
        HashMap::with_capacity(all_functions.len());
    let mut resolvable_calls: HashMap<(PathBuf, String), Vec<(PathBuf, String)>> =
        HashMap::with_capacity(all_functions.len());
    let mut graph = DiGraph::<(PathBuf, String), ()>::new();
    let mut index_of = HashMap::with_capacity(all_functions.len());

    for sf in files {
        for func in &sf.functions {
            let key = (sf.path.clone(), func.name.clone());
            func_hashes.insert(key.clone(), func.structural_hash());
            let idx = graph.add_node(key.clone());
            index_of.insert(key, idx);
        }
    }
    for sf in files {
        for func in &sf.functions {
            let caller_key = (sf.path.clone(), func.name.clone());
            let caller_idx = index_of[&caller_key];
            let callees = extract_resolvable_calls(
                func,
                &sf.path,
                &function_index,
                naming_env,
                contracts,
                Some(&rules.custom_dispatch_methods),
                Some(&rules.custom_queue_methods),
            );
            for callee in &callees {
                if let Some(&callee_idx) = index_of.get(callee) {
                    graph.add_edge(caller_idx, callee_idx, ());
                }
            }
            resolvable_calls.insert(caller_key, callees);
        }
    }

    // `petgraph::algo::tarjan_scc` on a `caller -> callee` graph returns SCCs in reverse
    // topological order (callees before callers), so non-recursive DAG chains converge in 1 pass.
    let scc_nodes = tarjan_scc(&graph);

    let mut summaries: SummaryTable = HashMap::new();
    let mut coverage_gaps = Vec::new();
    let mut seen_gaps = std::collections::HashSet::new();
    // Tracks, per (file, function, CWE), whether the most recent assignment came from the cache —
    // a function can be revisited across multiple fixed-point rounds, so this is recorded per
    // key and summed once at the end (SC-004), not incremented per round.
    let mut served_from_cache: HashMap<(PathBuf, String, String), bool> = HashMap::new();

    let active_cwes = rules.active_cwes();
    let effective_budget = if work_budget == DEFAULT_WORK_BUDGET {
        work_budget.max(all_functions.len() * 15 * active_cwes.len().max(1))
    } else {
        work_budget
    };

    for cwe_id in active_cwes {
        let mut work_used = 0usize;
        for (file, name) in &all_functions {
            summaries
                .entry((file.clone(), name.clone(), cwe_id.to_string()))
                .or_insert_with(|| FunctionSummary {
                    function_name: name.clone(),
                    file: file.clone(),
                    cwe_id: cwe_id.to_string(),
                    ..Default::default()
                });
        }

        for scc in &scc_nodes {
            let is_cyclic = scc.len() > 1
                || (scc.len() == 1 && graph.contains_edge(scc[0], scc[0]));
            let max_scc_rounds = if is_cyclic {
                MAX_RECURSION_DEPTH.max(scc.len() + 1)
            } else {
                1
            };

            for _scc_round in 0..max_scc_rounds {
                let mut scc_changed = false;
                for &node_idx in scc {
                    let (file, name) = &graph[node_idx];
                    work_used += 1;
                    if work_used > effective_budget {
                        if seen_gaps.insert((file.clone(), name.clone())) {
                            coverage_gaps.push(CoverageGapFinding {
                                function: name.clone(),
                                file: file.clone(),
                                reason:
                                    "summary computation work budget exceeded; cross-function facts for \
                                     this function may be incomplete"
                                        .to_string(),
                                line: function_index
                                    .get(&(file.clone(), name.clone()))
                                    .map(|f| f.start_line)
                                    .unwrap_or(1),
                            });
                        }
                        continue;
                    }
                    let func_key = (file.clone(), name.clone());
                    let Some(&func) = function_index.get(&func_key) else {
                        continue;
                    };

                    let callee_keys: Vec<(String, String)> = resolvable_calls
                        .get(&func_key)
                        .map(|callees| {
                            callees
                                .iter()
                                .map(|(callee_file, callee_name)| {
                                    let key = summaries
                                        .get(&(
                                            callee_file.clone(),
                                            callee_name.clone(),
                                            cwe_id.to_string(),
                                        ))
                                        .map(|s| s.cache_key.clone())
                                        .unwrap_or_default();
                                    (callee_name.clone(), key)
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let func_hash = func_hashes
                        .get(&func_key)
                        .copied()
                        .unwrap_or_else(|| func.structural_hash());
                    let cache_key =
                        cache::compute_key_with_hash(func_hash, file, cwe_id, &callee_keys);
                    let key_of = (file.clone(), name.clone(), cwe_id.to_string());

                    if let Some(existing) = summaries.get(&key_of)
                        && !existing.cache_key.is_empty()
                        && existing.cache_key == cache_key
                    {
                        continue;
                    }

                    let new_summary = if let Some(cached) = cache_map.get(&cache_key) {
                        served_from_cache.insert(key_of.clone(), true);
                        cached.clone()
                    } else {
                        served_from_cache.insert(key_of.clone(), false);
                        let world = WorldIndex::new(rules)
                            .with_function_index(&function_index)
                            .with_summaries(&summaries)
                            .with_call_graph(&resolvable_calls)
                            .with_naming(naming_env)
                            .with_contracts(contracts)
                            .with_class_index(&class_index)
                            .with_class_hierarchy(&class_hierarchy_index)
                            .with_class_schemas(&class_schema_index);
                        let (hits, return_hits, field_mutation_paths) =
                            collect_summary_facts(file, func, cwe_id, &world);
                        let mut s = FunctionSummary {
                            function_name: name.clone(),
                            file: file.clone(),
                            cwe_id: cwe_id.to_string(),
                            cache_key: cache_key.clone(),
                            ..Default::default()
                        };
                        // Phase 23 (design spec 3.2): a contributing identity prefixed `self.`/
                        // `this.` is a receiver field pseudo-source (`analyze_for_cwe`'s seeding),
                        // not a genuine parameter — routed into the field-keyed maps instead of
                        // `param_sink_paths`/`param_return_path` so composition at a real call site
                        // (`engine::propagate::resolve_call`, which zips a caller's arguments
                        // against the callee's *actual* parameter list) never mistakes one for an
                        // argument-position match.
                        for hit in &hits {
                            for id in &hit.params {
                                match super::propagate::receiver_field_name(
                                    id,
                                    func.receiver_var.as_deref(),
                                ) {
                                    Some(field) => {
                                        s.field_sink_paths
                                            .entry(field.to_string())
                                            .or_default()
                                            .push(hit.path.clone());
                                    }
                                    None => {
                                        s.param_sink_paths
                                            .entry(id.clone())
                                            .or_default()
                                            .push(hit.path.clone());
                                    }
                                }
                            }
                        }
                        for hit in &return_hits {
                            for id in &hit.params {
                                if super::propagate::receiver_field_name(
                                    id,
                                    func.receiver_var.as_deref(),
                                )
                                .is_none()
                                {
                                    s.param_return_path
                                        .entry(id.clone())
                                        .or_insert_with(|| hit.path.clone());
                                }
                            }
                        }
                        s.field_mutation_paths = field_mutation_paths;
                        s.instance_state_in = s.field_sink_paths.keys().cloned().collect();
                        s.instance_state_out = s.field_mutation_paths.keys().cloned().collect();
                        s
                    };

                    let facts_differ = match summaries.get(&key_of) {
                        Some(old) => {
                            old.param_sink_paths != new_summary.param_sink_paths
                                || old.param_return_path != new_summary.param_return_path
                                || old.field_sink_paths != new_summary.field_sink_paths
                                || old.field_mutation_paths != new_summary.field_mutation_paths
                                || old.instance_state_in != new_summary.instance_state_in
                                || old.instance_state_out != new_summary.instance_state_out
                        }
                        None => true,
                    };
                    if facts_differ {
                        scc_changed = true;
                    }
                    summaries.insert(key_of, new_summary);
                }
                if !scc_changed {
                    break;
                }
            }
        }
    }

    for summary in summaries.values() {
        if !summary.cache_key.is_empty() {
            cache_map.insert(summary.cache_key.clone(), summary.clone());
        }
    }

    let reused_from_cache = served_from_cache.values().filter(|v| **v).count();
    let computed_fresh = served_from_cache.values().filter(|v| !**v).count();
    SummaryComputation {
        summaries,
        coverage_gaps,
        reused_from_cache,
        computed_fresh,
    }
}

/// (Defining file, function name) pairs for every call `func` makes that resolves — same-file by
/// bare name, or cross-file through the naming environment (Phase 3, research.md #4, #10 in
/// `005-cross-file-interprocedural-taint`) — used both for the call graph (`sccs`) and for
/// cache-key callee composition (research.md #6 in `004-intrafile-function-summaries`). A call
/// that resolves to neither is never collected here (`naming::resolve_call_target`'s `None` case).
pub(crate) fn extract_resolvable_calls(
    func: &FunctionIr,
    file: &Path,
    function_index: &FunctionIndex,
    env: &NamingEnvironment,
    contracts: Option<&[ApiContract]>,
    custom_dispatch: Option<&[String]>,
    custom_queue: Option<&[String]>,
) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    collect_calls_in_stmts(
        &func.body,
        file,
        function_index,
        env,
        contracts,
        custom_dispatch,
        custom_queue,
        &mut out,
    );
    out.sort();
    out.dedup();
    out
}

#[allow(clippy::too_many_arguments)]
fn collect_calls_in_stmts(
    stmts: &[Stmt],
    file: &Path,
    fi: &FunctionIndex,
    env: &NamingEnvironment,
    contracts: Option<&[ApiContract]>,
    custom_dispatch: Option<&[String]>,
    custom_queue: Option<&[String]>,
    out: &mut Vec<(PathBuf, String)>,
) {
    for stmt in stmts {
        match stmt {
            Stmt::Assign { value, .. } => collect_calls_in_expr(
                value,
                file,
                fi,
                env,
                contracts,
                custom_dispatch,
                custom_queue,
                out,
            ),
            Stmt::ExprStmt { expr, .. } => collect_calls_in_expr(
                expr,
                file,
                fi,
                env,
                contracts,
                custom_dispatch,
                custom_queue,
                out,
            ),
            Stmt::Return { value: Some(e), .. } => collect_calls_in_expr(
                e,
                file,
                fi,
                env,
                contracts,
                custom_dispatch,
                custom_queue,
                out,
            ),
            Stmt::Return { value: None, .. } | Stmt::Raise { .. } | Stmt::Other { .. } => {}
            Stmt::With {
                context_expr, body, ..
            } => {
                collect_calls_in_expr(
                    context_expr,
                    file,
                    fi,
                    env,
                    contracts,
                    custom_dispatch,
                    custom_queue,
                    out,
                );
                collect_calls_in_stmts(
                    body,
                    file,
                    fi,
                    env,
                    contracts,
                    custom_dispatch,
                    custom_queue,
                    out,
                );
            }
            Stmt::If {
                then_branch,
                else_branch,
                ..
            } => {
                collect_calls_in_stmts(
                    then_branch,
                    file,
                    fi,
                    env,
                    contracts,
                    custom_dispatch,
                    custom_queue,
                    out,
                );
                collect_calls_in_stmts(
                    else_branch,
                    file,
                    fi,
                    env,
                    contracts,
                    custom_dispatch,
                    custom_queue,
                    out,
                );
            }
            // Phase 23 (design spec 3.1): a lowered comprehension/`.map()`/`.forEach()`/range
            // loop can itself contain a same-file call (e.g. its body calling a sanitizing
            // helper) — descend into both the iterated collection expression and the body so
            // that call still contributes to this function's summary.
            Stmt::ForEach { iterable, body, .. } => {
                collect_calls_in_expr(
                    iterable,
                    file,
                    fi,
                    env,
                    contracts,
                    custom_dispatch,
                    custom_queue,
                    out,
                );
                collect_calls_in_stmts(
                    body,
                    file,
                    fi,
                    env,
                    contracts,
                    custom_dispatch,
                    custom_queue,
                    out,
                );
            }
            Stmt::Destructure { value, .. } => {
                collect_calls_in_expr(
                    value,
                    file,
                    fi,
                    env,
                    contracts,
                    custom_dispatch,
                    custom_queue,
                    out,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_calls_in_expr(
    expr: &Expr,
    file: &Path,
    fi: &FunctionIndex,
    env: &NamingEnvironment,
    contracts: Option<&[ApiContract]>,
    custom_dispatch: Option<&[String]>,
    custom_queue: Option<&[String]>,
    out: &mut Vec<(PathBuf, String)>,
) {
    match expr {
        Expr::Call { target, args, .. } => {
            let resolved = naming::resolve_call_target(target, file, fi, env)
                .or_else(|| {
                    tasks::resolve_task_callee_custom(
                        target,
                        args,
                        file,
                        fi,
                        env,
                        custom_dispatch,
                        custom_queue,
                    )
                })
                .or_else(|| services::resolve_cross_service_call(target, args, contracts?, fi));
            if let Some(resolved) = resolved {
                out.push(resolved);
            }
            if let CallTarget::MethodOnExpr { object, .. } = target {
                collect_calls_in_expr(
                    object,
                    file,
                    fi,
                    env,
                    contracts,
                    custom_dispatch,
                    custom_queue,
                    out,
                );
            }
            for a in args {
                collect_calls_in_expr(
                    a,
                    file,
                    fi,
                    env,
                    contracts,
                    custom_dispatch,
                    custom_queue,
                    out,
                );
            }
        }
        Expr::BinOp { left, right, .. } => {
            collect_calls_in_expr(
                left,
                file,
                fi,
                env,
                contracts,
                custom_dispatch,
                custom_queue,
                out,
            );
            collect_calls_in_expr(
                right,
                file,
                fi,
                env,
                contracts,
                custom_dispatch,
                custom_queue,
                out,
            );
        }
        Expr::FString { parts, .. } => {
            for p in parts {
                if let FStringPart::Interpolation(e) = p {
                    collect_calls_in_expr(
                        e,
                        file,
                        fi,
                        env,
                        contracts,
                        custom_dispatch,
                        custom_queue,
                        out,
                    );
                }
            }
        }
        Expr::Collection { elements, .. } => {
            for e in elements {
                collect_calls_in_expr(
                    e,
                    file,
                    fi,
                    env,
                    contracts,
                    custom_dispatch,
                    custom_queue,
                    out,
                );
            }
        }
        Expr::Dict { entries, .. } => {
            for (k, v) in entries {
                collect_calls_in_expr(
                    k,
                    file,
                    fi,
                    env,
                    contracts,
                    custom_dispatch,
                    custom_queue,
                    out,
                );
                collect_calls_in_expr(
                    v,
                    file,
                    fi,
                    env,
                    contracts,
                    custom_dispatch,
                    custom_queue,
                    out,
                );
            }
        }
        Expr::Subscript {
            value, subscript, ..
        } => {
            collect_calls_in_expr(
                value,
                file,
                fi,
                env,
                contracts,
                custom_dispatch,
                custom_queue,
                out,
            );
            collect_calls_in_expr(
                subscript,
                file,
                fi,
                env,
                contracts,
                custom_dispatch,
                custom_queue,
                out,
            );
        }
        Expr::Name { .. } | Expr::Literal { .. } | Expr::Other { .. } => {}
    }
}

/// The whole-scan call graph's strongly connected components (research.md #3 in
/// `004-intrafile-function-summaries`, FR-005; extended to span every file plus cross-file edges
/// resolved through the naming environment in Phase 3, research.md #4 in
/// `005-cross-file-interprocedural-taint`) — exposed for testing/reporting;
/// `compute_summaries`'s own fixed point doesn't depend on trusting a particular traversal order,
/// only on running enough global rounds to converge (see `bound` above), which is correct
/// regardless of component ordering. Nodes are (file, function name) pairs so two different
/// files' same-named functions don't collide.
#[allow(dead_code)]
pub fn sccs(files: &[SourceFile], env: &NamingEnvironment) -> Vec<Vec<(PathBuf, String)>> {
    let function_index: FunctionIndex = files
        .iter()
        .flat_map(|sf| {
            sf.functions
                .iter()
                .map(move |f| ((sf.path.clone(), f.name.clone()), f))
        })
        .collect();
    let mut graph = DiGraph::<(PathBuf, String), ()>::new();
    let mut index_of = HashMap::new();
    for sf in files {
        for func in &sf.functions {
            let key = (sf.path.clone(), func.name.clone());
            let idx = graph.add_node(key.clone());
            index_of.insert(key, idx);
        }
    }
    for sf in files {
        for func in &sf.functions {
            let caller_idx = index_of[&(sf.path.clone(), func.name.clone())];
            for callee in
                extract_resolvable_calls(func, &sf.path, &function_index, env, None, None, None)
            {
                if let Some(&callee_idx) = index_of.get(&callee) {
                    graph.add_edge(caller_idx, callee_idx, ());
                }
            }
        }
    }
    tarjan_scc(&graph)
        .into_iter()
        .map(|scc| scc.into_iter().map(|idx| graph[idx].clone()).collect())
        .collect()
}

pub fn default_cache_dir() -> PathBuf {
    cache::cache_dir_from_env()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::parser::parse_file;
    use std::path::Path;

    fn parse(src: &str) -> SourceFile {
        parse_file(Path::new("t.py"), src).expect("parses")
    }

    #[test]
    fn acyclic_chain_has_three_singleton_sccs() {
        let source = parse("def a(x):\n    b(x)\n\ndef b(x):\n    c(x)\n\ndef c(x):\n    pass\n");
        let env = NamingEnvironment::default();
        let sccs = sccs(&[source], &env);
        assert_eq!(sccs.len(), 3);
        assert!(sccs.iter().all(|scc| scc.len() == 1));
    }

    #[test]
    fn self_recursive_function_is_its_own_singleton_scc() {
        let source = parse("def a(x):\n    a(x)\n");
        let env = NamingEnvironment::default();
        let sccs = sccs(&[source], &env);
        assert_eq!(sccs.len(), 1);
        assert_eq!(sccs[0].len(), 1);
    }

    #[test]
    fn mutual_recursion_forms_one_scc_of_size_two() {
        let source = parse("def a(x):\n    b(x)\n\ndef b(x):\n    a(x)\n");
        let env = NamingEnvironment::default();
        let sccs = sccs(&[source], &env);
        assert_eq!(sccs.len(), 1);
        assert_eq!(sccs[0].len(), 2);
    }

    #[test]
    fn diamond_call_shape_has_four_singleton_sccs() {
        let source = parse(
            "def a(x):\n    b(x)\n    c(x)\n\ndef b(x):\n    d(x)\n\ndef c(x):\n    d(x)\n\ndef d(x):\n    pass\n",
        );
        let env = NamingEnvironment::default();
        let sccs = sccs(&[source], &env);
        assert_eq!(sccs.len(), 4);
        assert!(sccs.iter().all(|scc| scc.len() == 1));
    }

    #[test]
    fn mutual_recursion_terminates_and_produces_no_coverage_gap() {
        use crate::rules;
        let source = parse(
            "import os\n\ndef a(x, depth):\n    if depth <= 0:\n        os.system(x)\n    else:\n        b(x, depth - 1)\n\ndef b(x, depth):\n    a(x, depth - 1)\n",
        );
        let rule_set = rules::load_rules(Path::new("rules/python")).expect("rules load");
        let dir = std::env::temp_dir().join("flowscope-summary-test-recursion");
        let _ = std::fs::remove_dir_all(&dir);
        let env = NamingEnvironment::default();
        let result = compute_summaries(&[source], &env, &rule_set, &dir);
        assert!(
            result.coverage_gaps.is_empty(),
            "mutual recursion between two small functions must not hit the work budget"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cross_file_call_is_included_in_the_call_graph() {
        // Phase 3 (specs/005-cross-file-interprocedural-taint, research.md #4): a call graph
        // edge must span a file boundary when the naming environment resolves it, so SCC
        // ordering and cache invalidation account for cross-file dependents too.
        let entry = parse_file(
            Path::new("root/entry.py"),
            "from utils import helper\n\ndef entry(x):\n    helper(x)\n",
        )
        .expect("parses");
        let utils =
            parse_file(Path::new("root/utils.py"), "def helper(x):\n    pass\n").expect("parses");
        let env = naming::build(&[entry.clone(), utils.clone()], &[PathBuf::from("root")]);
        let sccs = sccs(&[entry, utils], &env);
        assert_eq!(sccs.len(), 2, "entry and helper are not mutually recursive");
        assert!(sccs.iter().all(|scc| scc.len() == 1));
    }

    #[test]
    fn test_custom_cwe_601_propagates_across_function_boundaries() {
        use crate::rules::model::DetectionRule;
        use crate::rules::{Kind, Pattern};

        let source = parse(
            "def helper(target):\n    return redirect_to(target)\n\ndef handler(user_url):\n    return helper(user_url)\n",
        );

        let mut rules = RuleSet::default();
        for cwe_id in ["CWE-601", "CWE-999"] {
            rules.rules.push(DetectionRule {
                cwe_id: cwe_id.to_string(),
                kind: Kind::Source,
                pattern: Pattern::Parameter {
                    parameter: "any".to_string(),
                },
                description: format!("{cwe_id} untrusted parameter"),
            });
            rules.rules.push(DetectionRule {
                cwe_id: cwe_id.to_string(),
                kind: Kind::Sink,
                pattern: Pattern::Call {
                    call: "redirect_to".to_string(),
                    keyword_args: None,
                },
                description: format!("{cwe_id} open redirect sink at redirect_to"),
            });
        }

        assert!(rules.active_cwes().contains(&"CWE-601"));
        assert!(rules.active_cwes().contains(&"CWE-999"));

        let env = NamingEnvironment::default();
        let mut cache_map = SummaryMap::new();
        let files = [source];
        let summary_comp = compute_summaries_in_memory(
            &files,
            &env,
            &rules,
            &mut cache_map,
            DEFAULT_WORK_BUDGET,
            None,
        );

        let function_index: FunctionIndex = files
            .iter()
            .flat_map(|sf| {
                sf.functions
                    .iter()
                    .map(move |f| ((sf.path.clone(), f.name.clone()), f))
            })
            .collect();
        let class_index = super::super::propagate::build_class_index(&function_index);
        let class_hierarchy = naming::build_class_hierarchy_index(&files);
        let class_schemas = super::super::propagate::build_class_schema_index(&files);

        let handler_func = files[0]
            .functions
            .iter()
            .find(|f| f.name == "handler")
            .expect("handler function present");
        let world = WorldIndex::new(&rules)
            .with_function_index(&function_index)
            .with_summaries(&summary_comp.summaries)
            .with_naming(&env)
            .with_class_index(&class_index)
            .with_class_hierarchy(&class_hierarchy)
            .with_class_schemas(&class_schemas);
        let findings = super::super::propagate::analyze_function_with_world(
            &files[0].path,
            handler_func,
            &world,
        );

        for cwe_id in ["CWE-601", "CWE-999"] {
            let finding = findings
                .iter()
                .find(|f| f.cwe_id == cwe_id)
                .unwrap_or_else(|| panic!("expected interprocedural finding for {cwe_id}"));
            assert!(
                finding.code_flow.len() >= 2,
                "expected multi-step interprocedural code_flow for {cwe_id}, got {:?}",
                finding.code_flow
            );
            assert!(
                finding.code_flow.iter().any(|step| {
                    step.function == "helper"
                        && step.line == 2
                        && step.message.contains("redirect_to")
                }),
                "expected code_flow to reach sink redirect_to inside helper for {cwe_id}, got {:?}",
                finding.code_flow
            );
        }
    }

    #[test]
    fn test_structural_hash_deterministic_and_sensitive_to_body_changes() {
        let f1 = parse("def foo(x):\n    return os.system(x)\n")
            .functions
            .remove(0);
        let f2 = parse("def foo(x):\n    return os.system(x)\n")
            .functions
            .remove(0);
        let f3 = parse("def foo(x):\n    return os.popen(x)\n")
            .functions
            .remove(0);
        let f4 = parse("def foo(x, y):\n    return os.system(x)\n")
            .functions
            .remove(0);

        assert_eq!(f1.structural_hash(), f2.structural_hash());
        assert_ne!(f1.structural_hash(), f3.structural_hash());
        assert_ne!(f1.structural_hash(), f4.structural_hash());
    }

    #[test]
    fn test_tarjan_scc_bottom_up_convergence_single_pass_for_dag() {
        use crate::rules;

        // Define callers before callees in source order: a -> b -> c -> d
        let source = parse(
            "import os\n\ndef a(x):\n    return b(x)\n\ndef b(x):\n    return c(x)\n\ndef c(x):\n    return d(x)\n\ndef d(x):\n    os.system(x)\n    return x\n",
        );
        let env = NamingEnvironment::default();
        let ordered_sccs = sccs(std::slice::from_ref(&source), &env);
        let ordered_names: Vec<&str> = ordered_sccs
            .iter()
            .map(|scc| scc[0].1.as_str())
            .collect();
        // Bottom-up reverse topological order: callees before callers (d, c, b, a)
        assert_eq!(ordered_names, vec!["d", "c", "b", "a"]);

        let rule_set = rules::load_rules(Path::new("rules/python")).expect("rules load");
        let active_cwe_count = rule_set.active_cwes().len();
        let mut cache_map = SummaryMap::new();
        // Exact budget for 1 pass per function per active CWE: 4 functions * active_cwe_count
        let exact_single_pass_budget = 4 * active_cwe_count;
        let comp = compute_summaries_in_memory(
            std::slice::from_ref(&source),
            &env,
            &rule_set,
            &mut cache_map,
            exact_single_pass_budget,
            None,
        );
        assert!(
            comp.coverage_gaps.is_empty(),
            "4-hop DAG must converge in 1 pass per function without exceeding budget"
        );
        assert_eq!(comp.computed_fresh, 4 * active_cwe_count);

        // Verify that `a`'s summary for CWE-078 has already converged to include the sink in `d`
        let a_summary = comp
            .summaries
            .get(&(PathBuf::from("t.py"), "a".to_string(), "CWE-078".to_string()))
            .expect("a summary present");
        assert!(
            a_summary.param_sink_paths.contains_key("x"),
            "top of 4-hop chain `a` must have `x` reaching sink after a single bottom-up pass"
        );
    }
}


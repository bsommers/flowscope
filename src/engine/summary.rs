//! Intra-file interprocedural composition (Phase 2, `specs/004-intrafile-function-summaries`):
//! builds a same-file call graph, computes per-function, per-CWE `FunctionSummary`s to a fixed
//! point (research.md #3), and persists them via `engine::cache` so taint flows spanning a chain
//! of same-file calls, of any depth, are detected with the same precision Phase 1 applies within
//! one function.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};

use petgraph::algo::tarjan_scc;
use petgraph::graph::DiGraph;
use rayon::prelude::*;
use twox_hash::XxHash64;

use crate::contracts::ApiContract;
use crate::ir::{CallTarget, Expr, FStringPart, FunctionIr, SourceFile, Stmt};
use crate::rules::RuleSet;

use super::cache;
use super::model::{CodeFlowStep, CoverageGapFinding, FunctionSummary};
use super::naming::{self, ClassHierarchyIndex, NamingEnvironment};
use super::propagate::{
    BareClassIndex, ClassIndex, ClassSchemaIndex, FunctionIndex, SourceMode, SummaryTable,
    WorldIndex, collect_summary_facts,
};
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

/// Precomputed whole-program indices built once per scan and shared across summary computation
/// and final taint propagation (`ScanPipeline`).
pub struct PrebuiltIndices<'a> {
    pub function_index: FunctionIndex<'a>,
    pub class_index: ClassIndex,
    pub class_hierarchy_index: ClassHierarchyIndex,
    pub class_schema_index: ClassSchemaIndex,
    pub bare_index: BareClassIndex,
}

impl<'a> PrebuiltIndices<'a> {
    pub fn build(files: &'a [SourceFile]) -> Self {
        let function_index: FunctionIndex<'a> = files
            .iter()
            .flat_map(|sf| {
                sf.functions
                    .iter()
                    .map(move |f| ((sf.path.clone(), f.name.clone()), f))
            })
            .collect();
        let class_index = super::propagate::build_class_index(&function_index);
        let class_hierarchy_index = naming::build_class_hierarchy_index(files);
        let class_schema_index = super::propagate::build_class_schema_index(files);
        let bare_index =
            BareClassIndex::build(&class_index, &class_hierarchy_index, &class_schema_index);
        Self {
            function_index,
            class_index,
            class_hierarchy_index,
            class_schema_index,
            bare_index,
        }
    }
}

type MethodTargetIndex = HashMap<String, Vec<(PathBuf, String)>>;

fn build_method_and_constructor_indices(
    function_index: &FunctionIndex<'_>,
) -> (MethodTargetIndex, MethodTargetIndex) {
    let mut method_index: MethodTargetIndex = HashMap::new();
    let mut constructor_index: MethodTargetIndex = HashMap::new();
    for ((file_path, full_name), func) in function_index {
        let (cls_name, method_name) = if let Some((cls_prefix, m)) = full_name.rsplit_once('.') {
            (func.class_name.as_deref().unwrap_or(cls_prefix), m)
        } else if let Some(cls) = func.class_name.as_deref() {
            (cls, full_name.as_str())
        } else {
            continue;
        };
        if cls_name.is_empty() || method_name.is_empty() {
            continue;
        }
        let target = (file_path.clone(), full_name.clone());
        method_index
            .entry(method_name.to_string())
            .or_default()
            .push(target.clone());
        if matches!(method_name, "__init__" | "constructor") {
            let cls_bare = cls_name.rsplit('.').next().unwrap_or(cls_name);
            constructor_index
                .entry(cls_bare.to_string())
                .or_default()
                .push(target);
        }
    }
    for list in method_index.values_mut() {
        list.sort();
        list.dedup();
    }
    for list in constructor_index.values_mut() {
        list.sort();
        list.dedup();
    }
    (method_index, constructor_index)
}

fn compute_context_hash(
    rules: &RuleSet,
    cwe_id: &str,
    class_schemas: &ClassSchemaIndex,
    class_hierarchy: &ClassHierarchyIndex,
    source_mode: SourceMode,
) -> u64 {
    let mut hasher = XxHash64::with_seed(0);
    cwe_id.hash(&mut hasher);
    source_mode.hash(&mut hasher);
    for r in &rules.rules {
        if r.cwe_id == cwe_id {
            r.hash(&mut hasher);
        }
    }
    rules.custom_dispatch_methods.hash(&mut hasher);
    rules.custom_queue_methods.hash(&mut hasher);

    let mut schema_files: Vec<_> = class_schemas.keys().collect();
    schema_files.sort();
    for file in schema_files {
        file.to_string_lossy().hash(&mut hasher);
        let file_map = &class_schemas[file];
        let mut classes: Vec<_> = file_map.keys().collect();
        classes.sort();
        for cls in classes {
            cls.hash(&mut hasher);
            file_map[cls].hash(&mut hasher);
        }
    }

    let mut chi_files: Vec<_> = class_hierarchy.keys().collect();
    chi_files.sort();
    for file in chi_files {
        file.to_string_lossy().hash(&mut hasher);
        let file_map = &class_hierarchy[file];
        let mut bases: Vec<_> = file_map.keys().collect();
        bases.sort();
        for base in bases {
            base.hash(&mut hasher);
            file_map[base].hash(&mut hasher);
        }
    }

    hasher.finish()
}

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
    let indices = PrebuiltIndices::build(files);
    compute_summaries_with_indices(
        files,
        naming_env,
        rules,
        cache_dir,
        work_budget,
        contracts,
        &indices,
    )
}

/// Same as `compute_summaries_with_budget`, but reuses prebuilt indices so `ScanPipeline` builds
/// `FunctionIndex`, `ClassIndex`, `ClassHierarchyIndex`, `ClassSchemaIndex`, and `BareClassIndex`
/// only once per scan.
pub fn compute_summaries_with_indices(
    files: &[SourceFile],
    naming_env: &NamingEnvironment,
    rules: &RuleSet,
    cache_dir: &Path,
    work_budget: usize,
    contracts: Option<&[ApiContract]>,
    indices: &PrebuiltIndices<'_>,
) -> SummaryComputation {
    compute_summaries_with_mode(
        files,
        naming_env,
        rules,
        cache_dir,
        work_budget,
        contracts,
        indices,
        SourceMode::Framework,
    )
}

/// Same as `compute_summaries_with_indices`, parameterized by [`SourceMode`] so summary cache
/// keys remain isolated between `Framework` and `AllParams` modes.
#[allow(clippy::too_many_arguments)]
pub fn compute_summaries_with_mode(
    files: &[SourceFile],
    naming_env: &NamingEnvironment,
    rules: &RuleSet,
    cache_dir: &Path,
    work_budget: usize,
    contracts: Option<&[ApiContract]>,
    indices: &PrebuiltIndices<'_>,
    source_mode: SourceMode,
) -> SummaryComputation {
    let mut persisted = cache::load(cache_dir);
    let had_cache_file = cache_dir.join("summary-cache.json").is_file();
    let before_len = persisted.len();
    let computation = compute_summaries_in_memory_with_mode(
        files,
        naming_env,
        rules,
        &mut persisted,
        work_budget,
        contracts,
        indices,
        source_mode,
    );
    if !had_cache_file || computation.computed_fresh > 0 || persisted.len() != before_len {
        cache::save(cache_dir, &computation.summaries);
    }
    computation
}

/// Computes `FunctionSummary` entries to a fixed point using an in-memory `SummaryMap` without
/// performing any filesystem reads or writes. Used by interactive callers (such as `LspHandler`)
/// to avoid disk I/O contention while still reusing cached function summaries across keystrokes.
#[allow(dead_code)]
pub fn compute_summaries_in_memory(
    files: &[SourceFile],
    naming_env: &NamingEnvironment,
    rules: &RuleSet,
    cache_map: &mut SummaryMap,
    work_budget: usize,
    contracts: Option<&[ApiContract]>,
) -> SummaryComputation {
    let indices = PrebuiltIndices::build(files);
    compute_summaries_in_memory_with_indices(
        files,
        naming_env,
        rules,
        cache_map,
        work_budget,
        contracts,
        &indices,
    )
}

/// Computes `FunctionSummary` entries to a fixed point using an in-memory `SummaryMap` and
/// caller-supplied [`PrebuiltIndices`].
pub fn compute_summaries_in_memory_with_indices(
    files: &[SourceFile],
    naming_env: &NamingEnvironment,
    rules: &RuleSet,
    cache_map: &mut SummaryMap,
    work_budget: usize,
    contracts: Option<&[ApiContract]>,
    indices: &PrebuiltIndices<'_>,
) -> SummaryComputation {
    compute_summaries_in_memory_with_mode(
        files,
        naming_env,
        rules,
        cache_map,
        work_budget,
        contracts,
        indices,
        SourceMode::Framework,
    )
}

/// Computes `FunctionSummary` entries to a fixed point with explicit [`SourceMode`].
#[allow(clippy::too_many_arguments)]
pub fn compute_summaries_in_memory_with_mode(
    files: &[SourceFile],
    naming_env: &NamingEnvironment,
    rules: &RuleSet,
    cache_map: &mut SummaryMap,
    work_budget: usize,
    contracts: Option<&[ApiContract]>,
    indices: &PrebuiltIndices<'_>,
    source_mode: SourceMode,
) -> SummaryComputation {
    let function_index = &indices.function_index;
    let class_index = &indices.class_index;
    let class_hierarchy_index = &indices.class_hierarchy_index;
    let class_schema_index = &indices.class_schema_index;
    let bare_index = &indices.bare_index;

    let (method_index, constructor_index) = build_method_and_constructor_indices(function_index);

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
            let callees = extract_resolvable_calls_with_methods(
                func,
                &sf.path,
                function_index,
                naming_env,
                contracts,
                Some(&rules.custom_dispatch_methods),
                Some(&rules.custom_queue_methods),
                Some(&method_index),
                Some(&constructor_index),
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

    let active_cwes = rules.active_taint_cwes();
    let effective_budget = if work_budget == DEFAULT_WORK_BUDGET {
        work_budget.max(all_functions.len() * 15 * active_cwes.len().max(1))
    } else {
        work_budget
    };
    let rule_index = crate::rules::RuleIndex::build(rules);
    let cache_ref: &SummaryMap = &*cache_map;

    let per_cwe_results: Vec<(
        SummaryTable,
        Vec<CoverageGapFinding>,
        usize,
        usize,
    )> = active_cwes
        .par_iter()
        .map(|&cwe_id| {
            let context_hash = compute_context_hash(
                rules,
                cwe_id,
                class_schema_index,
                class_hierarchy_index,
                source_mode,
            );
            let mut cwe_summaries: SummaryTable = HashMap::with_capacity(all_functions.len());
            let mut cwe_gaps: Vec<CoverageGapFinding> = Vec::new();
            let mut cwe_seen_gaps = std::collections::HashSet::new();
            let mut cwe_reused = 0usize;
            let mut cwe_fresh = 0usize;
            let mut work_used = 0usize;

            for (file, name) in &all_functions {
                cwe_summaries
                    .entry((file.clone(), name.clone(), cwe_id.to_string()))
                    .or_insert_with(|| FunctionSummary {
                        function_name: name.clone(),
                        file: file.clone(),
                        cwe_id: cwe_id.to_string(),
                        ..Default::default()
                    });
            }

            for scc in &scc_nodes {
                let is_cyclic =
                    scc.len() > 1 || (scc.len() == 1 && graph.contains_edge(scc[0], scc[0]));
                let max_scc_rounds = if is_cyclic {
                    MAX_RECURSION_DEPTH.max(scc.len() + 1)
                } else {
                    1
                };

                let mut converged = false;
                for _scc_round in 0..max_scc_rounds {
                    let mut scc_changed = false;
                    for &node_idx in scc {
                        let (file, name) = &graph[node_idx];
                        work_used += 1;
                        if work_used > effective_budget {
                            if cwe_seen_gaps.insert((file.clone(), name.clone())) {
                                cwe_gaps.push(CoverageGapFinding {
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
                                        let key = cwe_summaries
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
                        let cache_key = cache::compute_key_with_context_hash(
                            func_hash,
                            context_hash,
                            file,
                            cwe_id,
                            &callee_keys,
                        );
                        let key_of = (file.clone(), name.clone(), cwe_id.to_string());

                        if let Some(existing) = cwe_summaries.get(&key_of)
                            && !existing.cache_key.is_empty()
                            && existing.cache_key == cache_key
                        {
                            continue;
                        }

                        let new_summary = if let Some(cached) = cache_ref.get(&cache_key) {
                            cwe_reused += 1;
                            cached.clone()
                        } else {
                            cwe_fresh += 1;
                            let world = WorldIndex::new(rules)
                                .with_rule_index(&rule_index)
                                .with_function_index(function_index)
                                .with_summaries(&cwe_summaries)
                                .with_naming(naming_env)
                                .with_contracts(contracts)
                                .with_class_index(class_index)
                                .with_class_hierarchy(class_hierarchy_index)
                                .with_class_schemas(class_schema_index)
                                .with_bare_index(bare_index)
                                .with_source_mode(source_mode);
                            let (hits, return_hits, field_mutation_paths) =
                                collect_summary_facts(file, func, cwe_id, &world);
                            let mut s = FunctionSummary {
                                function_name: name.clone(),
                                file: file.clone(),
                                cwe_id: cwe_id.to_string(),
                                cache_key: cache_key.clone(),
                                ..Default::default()
                            };
                            for hit in &hits {
                                for id in &hit.params {
                                    match super::propagate::receiver_field_name(
                                        id,
                                        func.receiver_var.as_deref(),
                                    ) {
                                        Some(field) => {
                                            push_shortest_sink_path(
                                                s.field_sink_paths
                                                    .entry(field.to_string())
                                                    .or_default(),
                                                hit.path.clone(),
                                            );
                                        }
                                        None => {
                                            push_shortest_sink_path(
                                                s.param_sink_paths.entry(id.clone()).or_default(),
                                                hit.path.clone(),
                                            );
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
                                        match s.param_return_path.entry(id.clone()) {
                                            std::collections::hash_map::Entry::Occupied(mut e) => {
                                                if hit.path.len() < e.get().len() {
                                                    e.insert(hit.path.clone());
                                                }
                                            }
                                            std::collections::hash_map::Entry::Vacant(e) => {
                                                e.insert(hit.path.clone());
                                            }
                                        }
                                    }
                                }
                            }
                            s.field_mutation_paths = field_mutation_paths;
                            s.instance_state_in = s.field_sink_paths.keys().cloned().collect();
                            s.instance_state_out = s.field_mutation_paths.keys().cloned().collect();
                            s
                        };

                        let facts_differ = match cwe_summaries.get(&key_of) {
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
                        cwe_summaries.insert(key_of, new_summary);
                    }
                    if !scc_changed {
                        converged = true;
                        break;
                    }
                }
                if is_cyclic && !converged {
                    for &node_idx in scc {
                        let (file, name) = &graph[node_idx];
                        if cwe_seen_gaps.insert((file.clone(), name.clone())) {
                            cwe_gaps.push(CoverageGapFinding {
                                function: name.clone(),
                                file: file.clone(),
                                reason:
                                    "recursive SCC did not converge within maximum recursion depth; \
                                     cross-function facts for this function may be incomplete"
                                        .to_string(),
                                line: function_index
                                    .get(&(file.clone(), name.clone()))
                                    .map(|f| f.start_line)
                                    .unwrap_or(1),
                            });
                        }
                    }
                }
            }

            (cwe_summaries, cwe_gaps, cwe_reused, cwe_fresh)
        })
        .collect();

    let mut summaries: SummaryTable =
        HashMap::with_capacity(all_functions.len() * active_cwes.len());
    let mut coverage_gaps = Vec::new();
    let mut seen_gaps = std::collections::HashSet::new();
    let mut reused_from_cache = 0usize;
    let mut computed_fresh = 0usize;

    for (cwe_summaries, cwe_gaps, cwe_reused, cwe_fresh) in per_cwe_results {
        summaries.extend(cwe_summaries);
        for gap in cwe_gaps {
            if seen_gaps.insert((gap.file.clone(), gap.function.clone())) {
                coverage_gaps.push(gap);
            }
        }
        reused_from_cache += cwe_reused;
        computed_fresh += cwe_fresh;
    }

    for summary in summaries.values() {
        if !summary.cache_key.is_empty() {
            cache_map.insert(summary.cache_key.clone(), summary.clone());
        }
    }
    // Prune stale entries for any file included in this scan whose cache_key was superseded.
    let scanned_files: std::collections::HashSet<&Path> =
        files.iter().map(|sf| sf.path.as_path()).collect();
    let active_keys: std::collections::HashSet<&str> = summaries
        .values()
        .filter(|s| !s.cache_key.is_empty())
        .map(|s| s.cache_key.as_str())
        .collect();
    cache_map.retain(|k, v| {
        !scanned_files.contains(v.file.as_path()) || active_keys.contains(k.as_str())
    });

    SummaryComputation {
        summaries,
        coverage_gaps,
        reused_from_cache,
        computed_fresh,
    }
}

fn push_shortest_sink_path(paths: &mut Vec<Vec<CodeFlowStep>>, candidate: Vec<CodeFlowStep>) {
    if let Some(cand_last) = candidate.last() {
        for existing in paths.iter_mut() {
            if let Some(ex_last) = existing.last()
                && ex_last.file == cand_last.file
                && ex_last.line == cand_last.line
                && ex_last.message == cand_last.message
            {
                if candidate.len() < existing.len() {
                    *existing = candidate;
                }
                return;
            }
        }
    }
    paths.push(candidate);
}

/// (Defining file, function name) pairs for every call `func` makes that resolves — same-file by
/// bare name, or cross-file through the naming environment, plus class constructors and receiver
/// methods.
#[allow(dead_code)]
pub(crate) fn extract_resolvable_calls(
    func: &FunctionIr,
    file: &Path,
    function_index: &FunctionIndex,
    env: &NamingEnvironment,
    contracts: Option<&[ApiContract]>,
    custom_dispatch: Option<&[String]>,
    custom_queue: Option<&[String]>,
) -> Vec<(PathBuf, String)> {
    let (method_index, constructor_index) = build_method_and_constructor_indices(function_index);
    extract_resolvable_calls_with_methods(
        func,
        file,
        function_index,
        env,
        contracts,
        custom_dispatch,
        custom_queue,
        Some(&method_index),
        Some(&constructor_index),
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_resolvable_calls_with_methods(
    func: &FunctionIr,
    file: &Path,
    function_index: &FunctionIndex,
    env: &NamingEnvironment,
    contracts: Option<&[ApiContract]>,
    custom_dispatch: Option<&[String]>,
    custom_queue: Option<&[String]>,
    method_index: Option<&MethodTargetIndex>,
    constructor_index: Option<&MethodTargetIndex>,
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
        method_index,
        constructor_index,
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
    method_index: Option<&MethodTargetIndex>,
    constructor_index: Option<&MethodTargetIndex>,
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
                method_index,
                constructor_index,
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
                method_index,
                constructor_index,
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
                method_index,
                constructor_index,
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
                    method_index,
                    constructor_index,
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
                    method_index,
                    constructor_index,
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
                    method_index,
                    constructor_index,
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
                    method_index,
                    constructor_index,
                    out,
                );
            }
            Stmt::ForEach { iterable, body, .. } => {
                collect_calls_in_expr(
                    iterable,
                    file,
                    fi,
                    env,
                    contracts,
                    custom_dispatch,
                    custom_queue,
                    method_index,
                    constructor_index,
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
                    method_index,
                    constructor_index,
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
                    method_index,
                    constructor_index,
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
    method_index: Option<&MethodTargetIndex>,
    constructor_index: Option<&MethodTargetIndex>,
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
            // Add constructor and receiver method call edges so class methods and constructors
            // are summarized before their callers and included in caller cache keys.
            match target {
                CallTarget::Name(name) => {
                    if let Some(ci) = constructor_index {
                        let lookup = match env.resolve(file, name) {
                            Some(naming::Resolution::Resolved {
                                target_file,
                                target_name: Some(orig),
                            }) => Some((Some(target_file), orig.as_str())),
                            _ => Some((None, name.as_str())),
                        };
                        if let Some((target_file_opt, cls_name)) = lookup
                            && let Some(targets) = ci.get(cls_name)
                        {
                            for t in targets {
                                if target_file_opt.is_none_or(|tf| tf == t.0.as_path()) {
                                    out.push(t.clone());
                                }
                            }
                        }
                    }
                }
                CallTarget::Dotted(dotted) => {
                    if let Some((_, tail)) = dotted.rsplit_once('.') {
                        if let Some(ci) = constructor_index
                            && let Some(targets) = ci.get(tail)
                        {
                            out.extend(targets.iter().cloned());
                        }
                        if let Some(mi) = method_index
                            && let Some(targets) = mi.get(tail)
                        {
                            out.extend(targets.iter().cloned());
                        }
                    }
                }
                CallTarget::MethodOnExpr { object, attr } => {
                    if let Some(mi) = method_index
                        && let Some(targets) = mi.get(attr)
                    {
                        out.extend(targets.iter().cloned());
                    }
                    collect_calls_in_expr(
                        object,
                        file,
                        fi,
                        env,
                        contracts,
                        custom_dispatch,
                        custom_queue,
                        method_index,
                        constructor_index,
                        out,
                    );
                }
                // A direct call to a func-literal/IIFE has no named callee to add a call-graph
                // edge for.
                CallTarget::Lambda(..) => {}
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
                    method_index,
                    constructor_index,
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
                method_index,
                constructor_index,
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
                method_index,
                constructor_index,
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
                        method_index,
                        constructor_index,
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
                    method_index,
                    constructor_index,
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
                    method_index,
                    constructor_index,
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
                    method_index,
                    constructor_index,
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
                method_index,
                constructor_index,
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
                method_index,
                constructor_index,
                out,
            );
        }
        // A closure's own body isn't executed just because the closure expression is reached
        // (`Expr::Lambda`), so no calls to collect from it here — a *call* to a closure is
        // handled by taint propagation's own `local_closures` resolution, not the call-graph
        // builder this function feeds.
        Expr::Name { .. } | Expr::Literal { .. } | Expr::Other { .. } | Expr::Lambda { .. } => {}
    }
}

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
    let (method_index, constructor_index) = build_method_and_constructor_indices(&function_index);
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
            for callee in extract_resolvable_calls_with_methods(
                func,
                &sf.path,
                &function_index,
                env,
                None,
                None,
                None,
                Some(&method_index),
                Some(&constructor_index),
            ) {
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
                    receiver_type: None,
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
        let active_cwe_count = rule_set.active_taint_cwes().len();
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

    #[test]
    fn test_cross_file_receiver_method_call_graph_order_and_warm_cache_invalidation() {
        use crate::rules;

        // `a_caller.py` sorts lexicographically BEFORE `z_runner.py`.
        // `caller(cmd)` instantiates `Runner()` and calls `r.run(cmd)`.
        let caller_file = parse_file(
            Path::new("pkg/a_caller.py"),
            "from z_runner import Runner\n\ndef caller(cmd):\n    r = Runner()\n    r.run(cmd)\n\ndef entry():\n    x = input('cmd')\n    caller(x)\n",
        )
        .expect("parse a_caller.py");

        let safe_runner = parse_file(
            Path::new("pkg/z_runner.py"),
            "class Runner:\n    def run(self, cmd):\n        return cmd\n",
        )
        .expect("parse safe z_runner.py");

        let vuln_runner = parse_file(
            Path::new("pkg/z_runner.py"),
            "import os\n\nclass Runner:\n    def run(self, cmd):\n        os.system(cmd)\n",
        )
        .expect("parse vuln z_runner.py");

        let rule_set = rules::load_rules(Path::new("rules/python")).expect("rules load");
        let roots = vec![PathBuf::from("pkg")];
        let mut cache_map = SummaryMap::new();

        // 1. Warm the cache with the safe `Runner.run` implementation.
        let files_v1 = vec![caller_file.clone(), safe_runner];
        let env_v1 = naming::build(&files_v1, &roots);
        let comp_v1 = compute_summaries_in_memory(
            &files_v1,
            &env_v1,
            &rule_set,
            &mut cache_map,
            DEFAULT_WORK_BUDGET,
            None,
        );
        let caller_sum_v1 = comp_v1
            .summaries
            .get(&(
                PathBuf::from("pkg/a_caller.py"),
                "caller".to_string(),
                "CWE-078".to_string(),
            ))
            .expect("caller summary v1");
        assert!(
            caller_sum_v1.param_sink_paths.is_empty(),
            "safe Runner.run must not taint caller()"
        );

        // 2. Edit `Runner.run` in `z_runner.py` to call `os.system(cmd)` and rescan with warm cache.
        // Because `r.run(cmd)` is an edge in the call graph and callee key list, `Runner.run` is
        // summarized BEFORE `caller`, AND `caller`'s cache key changes so it is recomputed.
        let files_v2 = vec![caller_file, vuln_runner];
        let env_v2 = naming::build(&files_v2, &roots);
        let comp_v2 = compute_summaries_in_memory(
            &files_v2,
            &env_v2,
            &rule_set,
            &mut cache_map,
            DEFAULT_WORK_BUDGET,
            None,
        );
        let caller_sum_v2 = comp_v2
            .summaries
            .get(&(
                PathBuf::from("pkg/a_caller.py"),
                "caller".to_string(),
                "CWE-078".to_string(),
            ))
            .expect("caller summary v2");
        assert!(
            caller_sum_v2.param_sink_paths.contains_key("cmd"),
            "warm rescan after editing Runner.run in another file must invalidate caller cache and propagate CWE-078 sink"
        );
    }
}


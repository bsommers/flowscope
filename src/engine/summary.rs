//! Intra-file interprocedural composition (Phase 2, `specs/004-intrafile-function-summaries`):
//! builds a same-file call graph, computes per-function, per-CWE `FunctionSummary`s to a fixed
//! point (research.md #3), and persists them via `engine::cache` so taint flows spanning a chain
//! of same-file calls, of any depth, are detected with the same precision Phase 1 applies within
//! one function.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use petgraph::algo::tarjan_scc;
use petgraph::graph::DiGraph;

use crate::ir::{CallTarget, Expr, FStringPart, FunctionIr, SourceFile, Stmt};
use crate::rules::{RuleSet, loader::IN_SCOPE_CWES};

use super::cache;
use super::model::{CoverageGapFinding, FunctionSummary};
use super::propagate::{FunctionIndex, SummaryTable, collect_summary_facts};

/// Defensive resource-budget safety valve (research.md #3, FR-006): summary computation over a
/// same-file call graph is provably terminating — a monotonic, two-point-per-fact lattice over a
/// finite, same-file function set converges within a bound proportional to the function count —
/// so this is sized generously above any real or held-out sample, expected to essentially never
/// trigger on real code, but explicit and reported (never a silent skip) if it ever is hit.
pub const DEFAULT_WORK_BUDGET: usize = 100_000;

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

/// Computes every same-file function's `FunctionSummary`, for every in-scope CWE, to a fixed
/// point (research.md #3) — so a same-file call chain of any depth (the `/speckit-clarify`
/// decision), including direct or mutual recursion (FR-005), is composed correctly. Consults
/// and updates the persisted cache (`cache_dir`; FR-010; `contracts/summary-cache-schema.md`).
pub fn compute_summaries(
    file: &Path,
    source: &SourceFile,
    rules: &RuleSet,
    cache_dir: &Path,
) -> SummaryComputation {
    compute_summaries_with_budget(file, source, rules, cache_dir, DEFAULT_WORK_BUDGET)
}

/// Same as `compute_summaries`, but with an injectable work budget — used by tests to reliably
/// exercise the coverage-gap path (`contracts/coverage-gap-output.md`) without needing an
/// impractically large fixture to exceed the real, deliberately generous `WORK_BUDGET`.
pub fn compute_summaries_with_budget(
    file: &Path,
    source: &SourceFile,
    rules: &RuleSet,
    cache_dir: &Path,
    work_budget: usize,
) -> SummaryComputation {
    let function_index: FunctionIndex = source
        .functions
        .iter()
        .map(|f| (f.name.clone(), f))
        .collect();
    let all_names: Vec<String> = source.functions.iter().map(|f| f.name.clone()).collect();
    let persisted = cache::load(cache_dir);

    let mut summaries: SummaryTable = HashMap::new();
    let mut coverage_gaps = Vec::new();
    let mut work_used = 0usize;
    // Tracks, per (function, CWE), whether the most recent assignment came from the cache —
    // a function can be revisited across multiple fixed-point rounds, so this is recorded per
    // key and summed once at the end (SC-004), not incremented per round.
    let mut served_from_cache: HashMap<(String, String), bool> = HashMap::new();
    // A monotonic (`false -> true`-only) fact lattice over a finite, same-file function set
    // converges within `all_names.len() + 1` global rounds — a provable bound, not an invented
    // one (research.md #3).
    let bound = all_names.len() + 1;

    for cwe_id in IN_SCOPE_CWES {
        for name in &all_names {
            summaries
                .entry((name.clone(), cwe_id.to_string()))
                .or_insert_with(|| FunctionSummary {
                    function_name: name.clone(),
                    cwe_id: cwe_id.to_string(),
                    ..Default::default()
                });
        }

        let mut round = 0usize;
        loop {
            round += 1;
            let mut changed = false;
            for name in &all_names {
                work_used += 1;
                if work_used > work_budget {
                    coverage_gaps.push(CoverageGapFinding {
                        function: name.clone(),
                        file: file.to_path_buf(),
                        reason:
                            "same-file summary computation work budget exceeded; cross-function \
                             facts for this function may be incomplete"
                                .to_string(),
                        line: function_index.get(name).map(|f| f.start_line).unwrap_or(1),
                    });
                    continue;
                }
                let Some(&func) = function_index.get(name) else {
                    continue;
                };

                let callee_keys: Vec<(String, String)> =
                    extract_same_file_calls(func, &function_index)
                        .into_iter()
                        .map(|callee| {
                            let key = summaries
                                .get(&(callee.clone(), cwe_id.to_string()))
                                .map(|s| s.cache_key.clone())
                                .unwrap_or_default();
                            (callee, key)
                        })
                        .collect();
                let cache_key = cache::compute_key(func, cwe_id, &callee_keys);
                let key_of = (name.clone(), cwe_id.to_string());

                let new_summary = if let Some(cached) = persisted.get(&cache_key) {
                    served_from_cache.insert(key_of.clone(), true);
                    cached.clone()
                } else {
                    served_from_cache.insert(key_of.clone(), false);
                    let (hits, return_hits) = collect_summary_facts(
                        file,
                        func,
                        cwe_id,
                        rules,
                        &function_index,
                        &summaries,
                    );
                    let mut s = FunctionSummary {
                        function_name: name.clone(),
                        cwe_id: cwe_id.to_string(),
                        cache_key: cache_key.clone(),
                        ..Default::default()
                    };
                    for hit in &hits {
                        for param in &hit.params {
                            s.param_sink_paths
                                .entry(param.clone())
                                .or_default()
                                .push(hit.path.clone());
                        }
                    }
                    for hit in &return_hits {
                        for param in &hit.params {
                            s.param_return_path
                                .entry(param.clone())
                                .or_insert_with(|| hit.path.clone());
                        }
                    }
                    s
                };

                if summaries.get(&key_of) != Some(&new_summary) {
                    changed = true;
                }
                summaries.insert(key_of, new_summary);
            }
            if !changed || round > bound {
                break;
            }
        }
    }

    cache::save(cache_dir, &summaries);
    let reused_from_cache = served_from_cache.values().filter(|v| **v).count();
    let computed_fresh = served_from_cache.values().filter(|v| !**v).count();
    SummaryComputation {
        summaries,
        coverage_gaps,
        reused_from_cache,
        computed_fresh,
    }
}

/// Names of every same-file function `func` calls by a bare name resolvable in
/// `function_index` — used both for the call graph (`sccs`) and for cache-key composition
/// (research.md #6). A `Dotted`/`MethodOnExpr` target is never a same-file top-level function
/// call in this IR (research.md #1-2), so it's never collected here.
fn extract_same_file_calls(func: &FunctionIr, function_index: &FunctionIndex) -> Vec<String> {
    let mut out = Vec::new();
    collect_calls_in_stmts(&func.body, function_index, &mut out);
    out.sort();
    out.dedup();
    out
}

fn collect_calls_in_stmts(stmts: &[Stmt], fi: &FunctionIndex, out: &mut Vec<String>) {
    for stmt in stmts {
        match stmt {
            Stmt::Assign { value, .. } => collect_calls_in_expr(value, fi, out),
            Stmt::ExprStmt { expr, .. } => collect_calls_in_expr(expr, fi, out),
            Stmt::Return { value: Some(e), .. } => collect_calls_in_expr(e, fi, out),
            Stmt::Return { value: None, .. } | Stmt::Raise { .. } | Stmt::Other { .. } => {}
            Stmt::With {
                context_expr, body, ..
            } => {
                collect_calls_in_expr(context_expr, fi, out);
                collect_calls_in_stmts(body, fi, out);
            }
            Stmt::If {
                then_branch,
                else_branch,
                ..
            } => {
                collect_calls_in_stmts(then_branch, fi, out);
                collect_calls_in_stmts(else_branch, fi, out);
            }
        }
    }
}

fn collect_calls_in_expr(expr: &Expr, fi: &FunctionIndex, out: &mut Vec<String>) {
    match expr {
        Expr::Call { target, args, .. } => {
            if let CallTarget::Name(name) = target
                && fi.contains_key(name)
            {
                out.push(name.clone());
            }
            if let CallTarget::MethodOnExpr { object, .. } = target {
                collect_calls_in_expr(object, fi, out);
            }
            for a in args {
                collect_calls_in_expr(a, fi, out);
            }
        }
        Expr::BinOp { left, right, .. } => {
            collect_calls_in_expr(left, fi, out);
            collect_calls_in_expr(right, fi, out);
        }
        Expr::FString { parts, .. } => {
            for p in parts {
                if let FStringPart::Interpolation(e) = p {
                    collect_calls_in_expr(e, fi, out);
                }
            }
        }
        Expr::Collection { elements, .. } => {
            for e in elements {
                collect_calls_in_expr(e, fi, out);
            }
        }
        Expr::Name { .. } | Expr::Literal { .. } | Expr::Other { .. } => {}
    }
}

/// The same-file call graph's strongly connected components (research.md #3, FR-005) — exposed
/// for testing/reporting; `compute_summaries`'s own fixed point doesn't depend on trusting a
/// particular traversal order, only on running enough global rounds to converge (see `bound`
/// above), which is correct regardless of component ordering.
pub fn sccs(source: &SourceFile) -> Vec<Vec<String>> {
    let function_index: FunctionIndex = source
        .functions
        .iter()
        .map(|f| (f.name.clone(), f))
        .collect();
    let mut graph = DiGraph::<String, ()>::new();
    let mut index_of = HashMap::new();
    for func in &source.functions {
        let idx = graph.add_node(func.name.clone());
        index_of.insert(func.name.clone(), idx);
    }
    for func in &source.functions {
        let caller_idx = index_of[&func.name];
        for callee in extract_same_file_calls(func, &function_index) {
            if let Some(&callee_idx) = index_of.get(&callee) {
                graph.add_edge(caller_idx, callee_idx, ());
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
        let sccs = sccs(&source);
        assert_eq!(sccs.len(), 3);
        assert!(sccs.iter().all(|scc| scc.len() == 1));
    }

    #[test]
    fn self_recursive_function_is_its_own_singleton_scc() {
        let source = parse("def a(x):\n    a(x)\n");
        let sccs = sccs(&source);
        assert_eq!(sccs.len(), 1);
        assert_eq!(sccs[0].len(), 1);
    }

    #[test]
    fn mutual_recursion_forms_one_scc_of_size_two() {
        let source = parse("def a(x):\n    b(x)\n\ndef b(x):\n    a(x)\n");
        let sccs = sccs(&source);
        assert_eq!(sccs.len(), 1);
        assert_eq!(sccs[0].len(), 2);
    }

    #[test]
    fn diamond_call_shape_has_four_singleton_sccs() {
        let source = parse(
            "def a(x):\n    b(x)\n    c(x)\n\ndef b(x):\n    d(x)\n\ndef c(x):\n    d(x)\n\ndef d(x):\n    pass\n",
        );
        let sccs = sccs(&source);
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
        let result = compute_summaries(Path::new("t.py"), &source, &rule_set, &dir);
        assert!(
            result.coverage_gaps.is_empty(),
            "mutual recursion between two small functions must not hit the work budget"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

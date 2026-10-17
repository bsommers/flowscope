---
status: passed
phase: 02-high-impact-engine-modular-refactoring-p1
verified: 2026-10-16
score: 10/10 must-haves verified
requirements:
  - MOD-01
  - MOD-02
  - PERF-01
---

# Phase 02 Verification Report: High-Impact Engine Modular Refactoring (P1)

**Goal**: Decompose the monolithic taint propagation engine around a cohesive `WorldIndex<'a>` context, remove hardcoded CWE restrictions, and optimize interprocedural summary convergence.
**Status**: `passed` (`10/10` must-haves verified)

## Must-Have Verification Matrix

### Plan 02-01 (`MOD-02`, `PERF-01`)

| # | Must-Have Truth / Artifact | Status | Evidence |
|---|----------------------------|--------|----------|
| 1 | `RuleSet::active_cwes(&self) -> Vec<&str>` returns all unique CWE IDs from `self.rules` unioned with `IN_SCOPE_CWES` in deterministic order | PASS | [src/rules/mod.rs](file:///home/bill/src/flowscope/src/rules/mod.rs#L21-L30) uses `BTreeSet<&str>` over `IN_SCOPE_CWES` and `self.rules.iter().map(\|r\| r.cwe_id.as_str())`. |
| 2 | `src/engine/summary.rs` and `src/engine/propagate/mod.rs` iterate over `rules.active_cwes()` instead of hardcoded `IN_SCOPE_CWES` | PASS | [src/engine/summary.rs](file:///home/bill/src/flowscope/src/engine/summary.rs#L188-L195) and [src/engine/propagate/mod.rs](file:///home/bill/src/flowscope/src/engine/propagate/mod.rs#L45) iterate `active_cwes()`. Zero occurrences of `IN_SCOPE_CWES` remain under `src/engine/`. |
| 3 | A custom rule with a non-default or custom CWE (`CWE-601` and `CWE-999`) propagates taint interprocedurally across helper functions and emits a finding | PASS | Verified by unit test [`test_custom_cwe_601_propagates_across_function_boundaries`](file:///home/bill/src/flowscope/src/engine/summary.rs#L846-L940). |
| 4 | `FunctionIr` and constituent IR types in `src/ir/mod.rs` derive `Hash`, and `FunctionIr::structural_hash(&self) -> u64` computes a deterministic structural hash | PASS | [src/ir/mod.rs](file:///home/bill/src/flowscope/src/ir/mod.rs#L63-L206) derives `Hash` on all IR AST nodes and implements [`FunctionIr::structural_hash`](file:///home/bill/src/flowscope/src/ir/mod.rs#L178-L186) using `XxHash64::with_seed(0)`. Verified by [`test_structural_hash_deterministic_and_sensitive_to_body_changes`](file:///home/bill/src/flowscope/src/engine/summary.rs#L943-L960). |
| 5 | `compute_summaries_in_memory` precomputes `FunctionIr` structural hashes once before the fixed-point loop (eliminating `format!("{func:?}")`) and traverses call-graph SCCs in bottom-up topological order via `petgraph::algo::tarjan_scc` | PASS | [src/engine/cache.rs](file:///home/bill/src/flowscope/src/engine/cache.rs#L64-L81) defines `compute_key_with_hash`; [src/engine/summary.rs](file:///home/bill/src/flowscope/src/engine/summary.rs#L139-L217) precomputes `func_hashes`, `resolvable_calls`, and `tarjan_scc(&graph)` once before the CWE loop. Verified by [`test_tarjan_scc_bottom_up_convergence_single_pass_for_dag`](file:///home/bill/src/flowscope/src/engine/summary.rs#L963-L1007). |

### Plan 02-02 (`MOD-01`)

| # | Must-Have Truth / Artifact | Status | Evidence |
|---|----------------------------|--------|----------|
| 6 | `WorldIndex<'a>` bundles the interprocedural analysis indices (`rules`, `function_index`, `summaries`, `call_graph`, `naming`, `contracts`, `class_hierarchy`, `class_index`, `class_schemas`, `export_map`, `route_index`, `decorators`) into a single cohesive context struct | PASS | [src/engine/propagate/context.rs](file:///home/bill/src/flowscope/src/engine/propagate/context.rs#L56-L150) defines `WorldIndex<'a>`, `AnalysisContext<'a>`, and builder methods. |
| 7 | `propagate_taint_with_world` and `analyze_function_with_world` eliminate 11-argument parameter threading across engine functions | PASS | [src/engine/propagate/mod.rs](file:///home/bill/src/flowscope/src/engine/propagate/mod.rs#L39-L64) defines `analyze_function_with_world` and `propagate_taint_with_world`, and `collect_summary_facts` / `analyze_for_cwe` take `(file, func, cwe_id, world)`. |
| 8 | `propagate_taint`, `propagate_taint_with_index`, and `analyze_function_composed` remain available as backwards-compatible wrappers delegating to `WorldIndex` | PASS | [src/engine/propagate/mod.rs](file:///home/bill/src/flowscope/src/engine/propagate/mod.rs#L69-L138) implements all three wrappers and [`test_propagate_taint_with_world_and_backwards_compat_wrappers`](file:///home/bill/src/flowscope/src/engine/propagate/mod.rs#L362-L483) verifies parity. |
| 9 | `ScanPipeline::analyze_source_files` in `src/engine/pipeline.rs` and `compute_summaries_in_memory` in `src/engine/summary.rs` construct and pass `WorldIndex` | PASS | [src/engine/pipeline.rs](file:///home/bill/src/flowscope/src/engine/pipeline.rs#L156-L176) and [src/engine/summary.rs](file:///home/bill/src/flowscope/src/engine/summary.rs#L283-L293) construct `WorldIndex` and call `propagate_taint_with_world` / `collect_summary_facts`. |
| 10 | `src/engine/propagate.rs` is decomposed into focused submodules under `src/engine/propagate/` with no single file exceeding 750 LOC | PASS | Old `src/engine/propagate.rs` removed. Submodule line counts: `context.rs` (202), `schema.rs` (223), `receiver.rs` (233), `expr.rs` (382), `sinks.rs` (482), `mod.rs` (484), `stmt.rs` (510) — all <= 750 LOC. |

## Requirements Cross-Reference (`REQUIREMENTS.md`)

| Requirement ID | Description | Plan | Verification Status |
|----------------|-------------|------|---------------------|
| `MOD-01` | Bundle the 11 interprocedural index parameters into a cohesive `WorldIndex<'a>` / `AnalysisContext<'a>` struct and decompose `src/engine/propagate.rs` into focused submodules. | `02-02-PLAN.md` | Verified & Passed |
| `MOD-02` | Replace hardcoded `IN_SCOPE_CWES` arrays in `src/engine/propagate.rs` and `src/engine/summary.rs` with dynamic `RuleSet::active_cwes()` discovery so custom YAML rules with arbitrary CWE IDs propagate interprocedurally. | `02-01-PLAN.md` | Verified & Passed |
| `PERF-01` | Traverse call-graph SCCs in reverse topological order (`petgraph::algo::tarjan_scc`) inside `src/engine/summary.rs::compute_summaries_with_budget` and precompute structural `u64` hashes on `FunctionIr` instead of calling `format!("{func:?}")` inside the summary convergence loop. | `02-01-PLAN.md` | Verified & Passed |

## Automated Test & Lint Results

- `cargo clippy --all-targets -- -D warnings`: 0 warnings, 0 errors.
- `cargo test --lib`: 176 passed, 0 failed.
- Contract & Integration tests (`coverage_gap_shape`, `cross_file_coverage_gap_shape`, `cache_reuse`, `cross_file_cache_reuse`, `recursion_termination`, `work_budget_scaling`, `test_instance_field_mutation_summaries`, `test_class_hierarchy_and_interfaces`, `test_dto_and_entrypoint_inference`, `test_comprehensions_and_transformers`): all passed (0 failures).

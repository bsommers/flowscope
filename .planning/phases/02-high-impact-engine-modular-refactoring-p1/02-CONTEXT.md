# Phase 2: High-Impact Engine Modular Refactoring (P1) - Context

**Gathered:** 2026-10-16
**Status:** Ready for planning
**Mode:** Auto-generated (Infrastructure/Engine Refactoring Phase)

<domain>
## Phase Boundary

Decompose the monolithic taint propagation engine around a cohesive `WorldIndex<'a>` context, remove hardcoded CWE restrictions (`IN_SCOPE_CWES`), and optimize interprocedural summary convergence (`MOD-01`, `MOD-02`, `PERF-01`).

</domain>

<decisions>
## Implementation Decisions

### Engine Context & `propagate.rs` Decomposition (`MOD-01`)
- Introduce a `WorldIndex<'a>` struct in `src/engine/` (e.g., `src/engine/context.rs` or `src/engine/mod.rs`) bundling the interprocedural indices passed across engine functions:
  - `rules: &'a RuleSet`
  - `summaries: &'a SummaryMap`
  - `call_graph: &'a CallGraph`
  - `naming: &'a NamingEnvironment`
  - `class_hierarchy: &'a ClassHierarchyIndex`
  - `class_index: &'a ClassIndex`
  - `class_schemas: &'a ClassSchemaIndex`
  - `export_map: &'a ModuleExportMap`
  - `route_index: &'a RouteIndex`
  - `decorators: &'a DecoratorRegistry`
- Provide a clean `propagate_taint_with_world(file: &FileIr, world: &WorldIndex<'_>) -> Result<Vec<Finding>>` entry point while keeping `propagate_taint` and `propagate_taint_with_index` as backwards-compatible wrappers so no existing external tests break.
- Decompose `src/engine/propagate.rs` (currently ~2,438 LOC) into focused submodules under `src/engine/propagate/` (or sibling modules in `src/engine/`) such that no single file under `src/engine/propagate*` exceeds 750 LOC.

### Dynamic CWE Discovery (`MOD-02`)
- Add `pub fn active_cwes(&self) -> Vec<&str>` (or `BTreeSet<&str>` / cached slice) on `RuleSet` in `src/rules/mod.rs` that collects all distinct CWE IDs from loaded rules (falling back to the default 12 CWEs when a `RuleSet` has rules without explicit CWEs or unioning with active rules).
- Replace all hardcoded `IN_SCOPE_CWES` loops in `src/engine/propagate*` and `src/engine/summary.rs` with `rules.active_cwes()`.
- Add a unit/integration test demonstrating a custom rule with a non-default CWE (e.g., `CWE-601` Open Redirect) propagating taint interprocedurally across helper functions and emitting a finding.

### Topological SCC Summary Convergence & Precomputed IR Hashing (`PERF-01`)
- Add a precomputed `structural_hash: u64` field (or helper computed once before the fixed-point loop using `std::collections::hash_map::DefaultHasher` + `Hash` on `FunctionIr`) so `src/engine/summary.rs::compute_summaries_with_budget` never calls `format!("{func:?}")` inside the convergence loop.
- Derive `Hash` on `FunctionIr` and its constituent IR types in `src/ir/mod.rs`.
- Use `petgraph::algo::tarjan_scc` on the call graph in `compute_summaries_with_budget` to process strongly connected components in bottom-up topological order (callees before callers), iterating to fixed-point per SCC and bounding cyclic SCCs by `max_recursion_depth`.

### Claude's Discretion
- Exact submodule split of `propagate` (e.g., `src/engine/propagate/mod.rs`, `context.rs`, `expr.rs`, `calls.rs`, `collections.rs`, `finding.rs`, `helpers.rs`, `tests.rs`) provided every file is <= 750 LOC and all existing tests pass without modification.

</decisions>

<code_context>
## Existing Code Insights

### Reusable Assets
- `src/engine/pipeline.rs`: `ScanPipeline` created in Phase 1 constructs all interprocedural indices in one place and can construct `WorldIndex` directly.
- `petgraph::algo::tarjan_scc`: Already available in `petgraph = "0.6"`.

### Established Patterns
- Backwards-compatible public wrapper functions (`propagate_taint`, `propagate_taint_with_index`) delegating to the new `WorldIndex`-based API.

### Integration Points
- `src/engine/mod.rs`, `src/engine/pipeline.rs`, `src/engine/propagate.rs`, `src/engine/summary.rs`, `src/rules/mod.rs`, `src/ir/mod.rs`.

</code_context>

<specifics>
## Specific Ideas

Refer to `docs/ARCHITECTURE_REVIEW.md` sections P1.1, P1.2, and P1.3 for exact coordinates and design details.

</specifics>

<deferred>
## Deferred Ideas

None — all P1 items are in scope for Phase 2.

</deferred>

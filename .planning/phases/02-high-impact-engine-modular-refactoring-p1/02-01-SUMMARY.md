---
phase: 02-high-impact-engine-modular-refactoring-p1
plan: 01
subsystem: engine-summary-rules
tags: [rules, cwe-discovery, ir-hashing, tarjan-scc, summary-convergence]

# Dependency graph
requires:
  - phase: 01-01
    provides: "compute_summaries_in_memory and SummaryMap in src/engine/summary.rs"
  - phase: 01-03
    provides: "Unified ScanPipeline in src/engine/pipeline.rs"
provides:
  - "Dynamic CWE discovery via RuleSet::active_cwes(&self) -> Vec<&str> in src/rules/mod.rs"
  - "Dynamic CWE iteration across src/engine/summary.rs and src/engine/propagate.rs"
  - "Hash derives across IR AST types and FunctionIr::structural_hash(&self) -> u64 in src/ir/mod.rs"
  - "Precomputed u64 structural hash cache key generation via compute_key_with_hash in src/engine/cache.rs"
  - "Bottom-up topological SCC summary convergence via petgraph::algo::tarjan_scc in src/engine/summary.rs"
affects: [phase-02, rules, ir, engine]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Dynamic CWE loop driven by RuleSet::active_cwes() instead of static IN_SCOPE_CWES slices"
    - "Precomputed FunctionIr::structural_hash() u64 keys and bottom-up Tarjan SCC convergence in compute_summaries_in_memory"

key-files:
  created: []
  modified:
    - src/rules/mod.rs
    - src/rules/loader.rs
    - src/ir/mod.rs
    - src/engine/cache.rs
    - src/engine/summary.rs
    - src/engine/propagate.rs

key-decisions:
  - "Defined RuleSet::active_cwes() to return the BTreeSet-sorted union of loader::IN_SCOPE_CWES and all cwe_id values in self.rules so custom YAML rules and framework models propagate interprocedurally without losing deterministic CWE ordering"
  - "Used twox_hash::XxHash64::with_seed(0) inside FunctionIr::structural_hash() and cache::compute_key_with_hash() to eliminate repeated format!(\"{func:?}\") string allocations while preserving cross-run cache key determinism"
  - "Traversed petgraph::algo::tarjan_scc(&graph) in compute_summaries_in_memory with 1 pass for non-cyclic SCCs and bounded fixed-point iteration (MAX_RECURSION_DEPTH = 16) for cyclic SCCs"

patterns-established:
  - "Engine passes must query rules.active_cwes() rather than importing loader::IN_SCOPE_CWES"
  - "Function AST structural hashing uses derived Hash + XxHash64::with_seed(0) rather than Debug string formatting"

requirements-completed:
  - MOD-02
  - PERF-01

coverage:
  - id: D1
    description: "RuleSet::active_cwes() dynamically unions IN_SCOPE_CWES and loaded rules, and summary.rs / propagate.rs iterate over rules.active_cwes() to propagate custom CWEs across function boundaries"
    requirement: MOD-02
    verification:
      - kind: unit
        ref: "src/engine/summary.rs#tests::test_custom_cwe_601_propagates_across_function_boundaries"
        status: pass
    human_judgment: false
  - id: D2
    description: "FunctionIr derives Hash and provides structural_hash() -> u64, cache::compute_key_with_hash avoids format!(\"{func:?}\"), and compute_summaries_in_memory converges SCCs in bottom-up topological order via tarjan_scc"
    requirement: PERF-01
    verification:
      - kind: unit
        ref: "src/engine/summary.rs#tests::test_structural_hash_deterministic_and_sensitive_to_body_changes"
        status: pass
      - kind: unit
        ref: "src/engine/summary.rs#tests::test_tarjan_scc_bottom_up_convergence_single_pass_for_dag"
        status: pass
      - kind: contract
        ref: "tests/contract/coverage_gap_shape.rs#tiny_work_budget_produces_an_explicit_coverage_gap_notification"
        status: pass
      - kind: integration
        ref: "tests/integration/cache_reuse.rs#second_scan_of_an_unchanged_file_recomputes_nothing"
        status: pass
    human_judgment: false

# Metrics
duration: 10min
completed: 2026-10-16
status: complete
---

# Phase 2 Plan 01: Dynamic CWE Discovery & Topological SCC Summary Convergence Summary

**Replaced hardcoded `IN_SCOPE_CWES` engine loops with dynamic `RuleSet::active_cwes()` discovery (`MOD-02`) and optimized interprocedural summary computation using precomputed `u64` `FunctionIr::structural_hash()` keys and bottom-up `tarjan_scc` topological traversal (`PERF-01`).**

## Performance

- **Duration:** 10 min
- **Started:** 2026-10-17T00:24:15Z
- **Completed:** 2026-10-17T00:34:25Z
- **Tasks:** 2
- **Files modified:** 6

## Accomplishments
- Implemented [`RuleSet::active_cwes`](src/rules/mod.rs) returning the deterministic sorted union of `IN_SCOPE_CWES` and all `cwe_id`s in `self.rules`, and relaxed [`load_rules`](src/rules/loader.rs) to accept any valid `CWE-<digits>` identifier.
- Updated [`analyze_function_composed`](src/engine/propagate.rs) and [`compute_summaries_in_memory`](src/engine/summary.rs) to iterate over `rules.active_cwes()` instead of `IN_SCOPE_CWES`.
- Derived `Hash`, `PartialEq`, and `Eq` across IR types in [`src/ir/mod.rs`](src/ir/mod.rs) and implemented `FunctionIr::structural_hash(&self) -> u64` using `XxHash64::with_seed(0)`.
- Added [`compute_key_with_hash`](src/engine/cache.rs) to compute summary cache keys directly from precomputed `u64` structural hashes, eliminating all `format!("{func:?}")` heap allocations.
- Refactored [`compute_summaries_in_memory`](src/engine/summary.rs) to precompute structural hashes and resolvable call edges once before the CWE loop and converge SCCs in bottom-up reverse topological order via `petgraph::algo::tarjan_scc`.

## Task Commits

Each task was committed atomically:

1. **Task 1: Implement RuleSet::active_cwes() and replace hardcoded IN_SCOPE_CWES loops in summary.rs and propagate.rs (MOD-02)** - `22caff0` (feat)
2. **Task 2: Derive Hash on IR types, add FunctionIr::structural_hash(), and refactor summary convergence to topological SCC order (PERF-01)** - `a501f09` (perf)

## Files Created/Modified
- `src/rules/mod.rs` - Added `RuleSet::active_cwes(&self) -> Vec<&str>`.
- `src/rules/loader.rs` - Allowed any valid `CWE-<digits>` rule identifier in `load_rules`.
- `src/ir/mod.rs` - Derived `Hash, PartialEq, Eq` on IR types and added `FunctionIr::structural_hash(&self) -> u64`.
- `src/engine/cache.rs` - Added `compute_key_with_hash` and updated `compute_key` to delegate to `func.structural_hash()`.
- `src/engine/summary.rs` - Precomputed structural hashes and call graph, converged SCCs bottom-up via `tarjan_scc`, and added unit tests for `MOD-02` and `PERF-01`.
- `src/engine/propagate.rs` - Replaced `IN_SCOPE_CWES` loop with `rules.active_cwes()`.

## Decisions Made
- Retained `CACHE_VERSION = 3` in `src/engine/cache.rs` because the JSON schema of `.flowscope/summary-cache.json` is unchanged and `compute_key_with_hash` hashes 8-byte `u64` little-endian structural hashes (preventing any key collision with prior debug-formatted keys) while preserving the `summary_cache_schema` contract test.
- Bounded cyclic SCC fixed-point iterations with `MAX_RECURSION_DEPTH = 16` (`MAX_RECURSION_DEPTH.max(scc.len() + 1)`) while running non-cyclic singleton SCCs in a single bottom-up pass (`max_scc_rounds = 1`).

## Deviations from Plan

None - plan executed exactly as written.

## Issues Encountered
None.

## User Setup Required
None - no external service configuration required.

## Next Phase Readiness
- Ready for Plan `02-02` (`MOD-01`: `WorldIndex<'a>` / `AnalysisContext<'a>` parameter object and `src/engine/propagate.rs` submodule decomposition).

---
*Phase: 02-high-impact-engine-modular-refactoring-p1*
*Completed: 2026-10-16*

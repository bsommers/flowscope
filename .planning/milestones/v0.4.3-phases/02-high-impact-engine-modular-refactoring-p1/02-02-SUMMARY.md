---
phase: 02-high-impact-engine-modular-refactoring-p1
plan: 02
subsystem: engine-propagate
tags: [world-index, analysis-context, modular-decomposition, taint-propagation]

# Dependency graph
requires:
  - phase: 01-03
    provides: "Unified ScanPipeline in src/engine/pipeline.rs"
  - phase: 02-01
    provides: "RuleSet::active_cwes() dynamic CWE discovery and Tarjan SCC summary convergence"
provides:
  - "WorldIndex<'a> and AnalysisContext<'a> context object in src/engine/propagate/context.rs"
  - "propagate_taint_with_world(file: &FileIr, world: &WorldIndex<'_>) -> Result<Vec<Finding>, ScanError> and analyze_function_with_world(file: &Path, func: &FunctionIr, world: &WorldIndex<'_>) -> Vec<Finding>"
  - "Backwards-compatible wrappers propagate_taint, propagate_taint_with_index, and analyze_function_composed"
  - "Modular decomposition of src/engine/propagate.rs (2,439 LOC) into 7 cohesive files under src/engine/propagate/ (every file <= 510 LOC)"
  - "ScanPipeline::analyze_source_files and compute_summaries_in_memory wired to WorldIndex"
affects: [phase-02, engine, propagate, pipeline, summary]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Interprocedural scan indices bundled into WorldIndex<'a> / AnalysisContext<'a> instead of 11-argument parameter lists"
    - "Focused submodule separation under src/engine/propagate/ (context, schema, receiver, stmt, expr, sinks, mod)"

key-files:
  created:
    - src/engine/propagate/mod.rs
    - src/engine/propagate/context.rs
    - src/engine/propagate/schema.rs
    - src/engine/propagate/receiver.rs
    - src/engine/propagate/stmt.rs
    - src/engine/propagate/expr.rs
    - src/engine/propagate/sinks.rs
  modified:
    - src/engine/mod.rs
    - src/engine/pipeline.rs
    - src/engine/summary.rs

key-decisions:
  - "Embedded &WorldIndex<'a> directly inside Ctx<'a> so all internal statement, expression, receiver, and sink walkers read interprocedural indices from ctx.world without duplicating 6 index reference fields"
  - "Kept propagate_taint, propagate_taint_with_index, and analyze_function_composed as thin wrappers constructing WorldIndex and delegating to propagate_taint_with_world / analyze_function_with_world for full backwards compatibility"

patterns-established:
  - "All interprocedural engine passes accept &WorldIndex<'_> rather than individual index parameters"
  - "Every file under src/engine/propagate/ remains strictly below 750 LOC (max 510 LOC in stmt.rs)"

requirements-completed:
  - MOD-01

coverage:
  - id: D1
    description: "WorldIndex<'a> bundles rules and all optional interprocedural indices; propagate_taint_with_world and collect_summary_facts accept &WorldIndex<'_>; ScanPipeline and summary.rs construct and pass WorldIndex; propagate.rs is split into 7 submodules each <= 750 LOC"
    requirement: MOD-01
    verification:
      - kind: unit
        ref: "src/engine/propagate/mod.rs#tests::test_propagate_taint_with_world_and_backwards_compat_wrappers"
        status: pass
      - kind: unit
        ref: "src/engine/summary.rs#tests::test_custom_cwe_601_propagates_across_function_boundaries"
        status: pass
      - kind: integration
        ref: "tests/integration/test_instance_field_mutation_summaries.rs"
        status: pass
      - kind: integration
        ref: "tests/integration/test_class_hierarchy_and_interfaces.rs"
        status: pass
      - kind: integration
        ref: "tests/integration/test_dto_and_entrypoint_inference.rs"
        status: pass
    human_judgment: false

# Metrics
duration: 13min
completed: 2026-10-16
status: complete
---

# Phase 2 Plan 02: WorldIndex Context & Taint Engine Submodule Decomposition Summary

**Introduced `WorldIndex<'a>` (`AnalysisContext<'a>`) to eliminate 11-argument parameter fan-out across the taint engine, wired `ScanPipeline` and `summary.rs` to `propagate_taint_with_world`, and decomposed the 2,439-line `src/engine/propagate.rs` monolith into 7 focused submodules (all <= 510 LOC) (`MOD-01`).**

## Performance

- **Duration:** 13 min
- **Started:** 2026-10-17T00:36:15Z
- **Completed:** 2026-10-17T00:49:48Z
- **Tasks:** 2
- **Files modified:** 10 (7 created under `src/engine/propagate/`, 1 monolith removed, 3 modified)

## Accomplishments
- Defined [`WorldIndex<'a>`](src/engine/propagate/context.rs) (aliased as `AnalysisContext<'a>`) bundling `rules`, `function_index`, `summaries`, `call_graph`, `naming`, `contracts`, `class_hierarchy`, `class_index`, `class_schemas`, `export_map`, `route_index`, and `decorators` with fluent builder methods.
- Decomposed the 2,439-line `src/engine/propagate.rs` monolith into 7 focused files under `src/engine/propagate/`:
  - `context.rs` (202 LOC): `WorldIndex<'a>`, `AnalysisContext<'a>`, `Ctx<'a>`, `ReceiverState`, `TaintValue`, `SinkHit`, `ReturnHit`, and index type aliases.
  - `schema.rs` (223 LOC): `build_class_index`, `build_class_schema_index`, `collect_dto_field_names`, and receiver field AST scanners.
  - `receiver.rs` (233 LOC): constructor binding, receiver method resolution, and CHA fan-out method chaining.
  - `stmt.rs` (510 LOC): statement block walker, destructuring/`ForEach` pattern binding, branch guard sanitization, and specialized block walking.
  - `expr.rs` (382 LOC): expression taint evaluation, call summary return composition, scalar neutralization, and CLI flag source seeding.
  - `sinks.rs` (482 LOC): sink expression checking, call resolution, CWE-specific sink guards, and finding/hit emission.
  - `mod.rs` (484 LOC): `propagate_taint_with_world`, `analyze_function_with_world`, backwards-compatible wrappers (`propagate_taint`, `propagate_taint_with_index`, `analyze_function_composed`), `collect_summary_facts`, `analyze_for_cwe`, and unit tests.
- Wired [`ScanPipeline::analyze_source_files`](src/engine/pipeline.rs) and [`compute_summaries_in_memory`](src/engine/summary.rs) to construct `WorldIndex` and call `propagate_taint_with_world` / `collect_summary_facts`.

## Task Commits

Each task was committed atomically:

1. **Task 1: Introduce WorldIndex and decompose src/engine/propagate.rs into focused submodules under src/engine/propagate/ (MOD-01)** - `1d43e21` (refactor)
2. **Task 2: Wire ScanPipeline and summary.rs to WorldIndex and add unit tests for propagate_taint_with_world (MOD-01)** - `0cd8113` (refactor)

## Files Created/Modified
- `src/engine/propagate/context.rs` - `WorldIndex<'a>`, `AnalysisContext<'a>`, `Ctx<'a>`, `ReceiverState`, `TaintValue`, `SinkHit`, `ReturnHit`, and type aliases.
- `src/engine/propagate/schema.rs` - Class and DTO schema index builders and receiver field AST walkers.
- `src/engine/propagate/receiver.rs` - Constructor binding and CHA receiver method chaining.
- `src/engine/propagate/stmt.rs` - Statement block walking, destructuring/comprehension bindings, and branch guard sanitization.
- `src/engine/propagate/expr.rs` - Expression taint evaluation, summary return composition, scalar neutralization, and CLI flag source seeding.
- `src/engine/propagate/sinks.rs` - Sink rule matching, call resolution, CWE-specific guards, and finding emission.
- `src/engine/propagate/mod.rs` - Public entrypoints (`propagate_taint_with_world`, `analyze_function_with_world`), backwards-compatible wrappers, `collect_summary_facts`, and unit tests.
- `src/engine/mod.rs` - Re-exported `WorldIndex`, `AnalysisContext`, `FileIr`, `propagate_taint`, `propagate_taint_with_index`, and `propagate_taint_with_world`.
- `src/engine/pipeline.rs` - Wired `ScanPipeline::analyze_source_files` to construct `WorldIndex` and invoke `propagate_taint_with_world`.
- `src/engine/summary.rs` - Wired `compute_summaries_in_memory` and unit tests to `WorldIndex`.

## Decisions Made
- Stored `world: &'a WorldIndex<'a>` directly inside `Ctx<'a>` rather than copying individual `Option<&...>` fields into `Ctx<'a>`, reducing `Ctx<'a>` from 14 fields to 9 and ensuring a single source of truth for interprocedural indices.
- Preserved `propagate_taint`, `propagate_taint_with_index`, and `analyze_function_composed` as thin wrappers around `WorldIndex` so external callers and existing tests continue to work without modification.

## Deviations from Plan

None - plan executed exactly as written.

## Issues Encountered
None.

## User Setup Required
None - no external service configuration required.

## Next Phase Readiness
- Phase 2 (`02-high-impact-engine-modular-refactoring-p1`) is complete (`MOD-01`, `MOD-02`, `PERF-01`). Ready for Phase 3 (`03-code-consolidation-security-hardening-p2`).

---
*Phase: 02-high-impact-engine-modular-refactoring-p1*
*Completed: 2026-10-16*

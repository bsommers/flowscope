---
phase: 01-critical-architectural-correctness-fixes-p0
plan: 03
subsystem: engine-pipeline
tags: [scan-pipeline, engine, cli, remediation, lsp, deduplication, suppressions]

# Dependency graph
requires:
  - phase: 01-01
    provides: "compute_summaries_in_memory and SummaryMap in src/engine/summary.rs"
  - phase: 01-02
    provides: "Structured JSON patch parsing across LLM providers"
provides:
  - "Unified ScanPipeline in src/engine/pipeline.rs encapsulating file discovery, IR parsing, index construction, summary computation, invariant checking, taint propagation, deduplication, and inline comment suppression filtering"
  - "collect_source_files, collect_python_files, compute_package_roots, deduplicate_findings, and filter_suppressed_findings in src/engine/pipeline.rs"
  - "Zero crate::cli imports in src/remediation/, breaking the cli <-> remediation circular dependency"
  - "Inline comment suppression (# flowscope: ignore / // flowscope: ignore) and finding deduplication honored in flowscope fix and remediation::context::scan_paths"
affects: [phase-02, engine, cli, remediation, lsp]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Single unified ScanPipeline builder/executor in src/engine/pipeline.rs shared across CLI, Fix, Remediation, and LSP"
    - "Unidirectional dependency hierarchy: cli -> remediation -> engine (zero back-edges to cli)"

key-files:
  created:
    - src/engine/pipeline.rs
  modified:
    - src/engine/mod.rs
    - src/cli/mod.rs
    - src/cli/fix.rs
    - src/remediation/context.rs
    - src/lsp/handler.rs
    - tests/integration/us3_flowscope_fix.rs

key-decisions:
  - "Extracted ScanPipeline::analyze_source_files as a pure in-memory analysis entry point accepting Option<&mut SummaryMap> so LspHandler and filesystem-backed ScanPipeline::execute share identical index construction, propagation, deduplication, and inline suppression filtering"
  - "Moved compute_package_roots and collect_source_files into src/engine/pipeline.rs and re-exported them in src/cli/mod.rs to break the cli <-> remediation cyclic dependency without breaking existing callers"

patterns-established:
  - "All scan entrypoints must delegate analysis to ScanPipeline or ScanPipeline::analyze_source_files rather than manually assembling engine indices"
  - "Domain subsystems (remediation, lsp, engine) must never import from crate::cli"

requirements-completed:
  - PIPE-01

coverage:
  - id: D1
    description: "Unified ScanPipeline in src/engine/pipeline.rs executes file discovery, IR parsing, index construction, summary computation, taint propagation, invariant checking, finding deduplication, and inline comment suppression filtering"
    requirement: PIPE-01
    verification:
      - kind: unit
        ref: "src/engine/pipeline.rs#tests::test_scan_pipeline_executes_and_honors_inline_suppressions"
        status: pass
      - kind: unit
        ref: "src/engine/pipeline.rs#tests::test_deduplicate_findings_prefers_longest_code_flow_at_same_sink_line"
        status: pass
      - kind: unit
        ref: "src/engine/pipeline.rs#tests::test_filter_suppressed_findings_honors_same_prev_and_next_line_suppressions"
        status: pass
      - kind: unit
        ref: "src/engine/pipeline.rs#tests::test_compute_package_roots_and_collect_source_files"
        status: pass
    human_judgment: false
  - id: D2
    description: "flowscope fix and remediation::context::scan_paths honor inline comment suppressions and finding deduplication identically to flowscope scan, with zero crate::cli imports in src/remediation/"
    requirement: PIPE-01
    verification:
      - kind: integration
        ref: "tests/integration/us3_flowscope_fix.rs#test_flowscope_fix_honors_inline_ignore_suppression"
        status: pass
      - kind: integration
        ref: "tests/integration/us3_flowscope_fix.rs#test_flowscope_fix_deduplicates_findings_at_same_sink_line"
        status: pass
    human_judgment: false

# Metrics
duration: 13min
completed: 2026-10-16
status: complete
---

# Phase 1 Plan 03: Unified ScanPipeline Extraction Summary

**Extracted a unified `ScanPipeline` in `src/engine/pipeline.rs` and refactored `cli`, `fix`, `remediation`, and `lsp` to delegate to it (`PIPE-01`), eliminating 4x duplicated scan setup, breaking the `cli <-> remediation` circular dependency, and ensuring `flowscope fix` and AI remediation honor inline suppressions and finding deduplication.**

## Performance

- **Duration:** 13 min
- **Started:** 2026-10-16T22:26:30Z
- **Completed:** 2026-10-16T22:39:30Z
- **Tasks:** 2
- **Files modified:** 7

## Accomplishments
- Created [`src/engine/pipeline.rs`](src/engine/pipeline.rs) with `ScanPipeline`, `ScanPipeline::analyze_source_files`, `compute_package_roots`, `collect_source_files`, `collect_python_files`, `deduplicate_findings`, and `filter_suppressed_findings`.
- Refactored [`run_scan`](src/cli/mod.rs), [`generate_proposals_from_scan`](src/cli/fix.rs), [`scan_paths`](src/remediation/context.rs), and [`LspHandler::analyze_text_with_cache`](src/lsp/handler.rs) to use `ScanPipeline`, removing ~400 lines of duplicated ceremony.
- Eliminated all `crate::cli` references from `src/remediation/`.
- Added unit and integration regression tests verifying that `flowscope fix` and `remediation::context::scan_paths` honor `# flowscope: ignore` suppressions and deduplicate multi-caller findings at the same sink line.

## Task Commits

Each task was committed atomically:

1. **Task 1: Create src/engine/pipeline.rs with unified ScanPipeline, file discovery, deduplication, and suppression filtering (PIPE-01)** - `dd48f08` (feat)
2. **Task 2: Refactor cli, fix, remediation, and lsp to use ScanPipeline and eliminate crate::cli imports in remediation (PIPE-01)** - `e76f88c` (refactor)

## Files Created/Modified
- `src/engine/pipeline.rs` - Unified `ScanPipeline`, file discovery (`collect_source_files`, `compute_package_roots`), `deduplicate_findings`, `filter_suppressed_findings`, and unit tests.
- `src/engine/mod.rs` - Exported `pub mod pipeline;` and `pub use pipeline::ScanPipeline;`.
- `src/cli/mod.rs` - Re-exported `collect_python_files`, `collect_source_files`, and `compute_package_roots` from `engine::pipeline` and delegated `run_scan` to `ScanPipeline`.
- `src/cli/fix.rs` - Delegated `generate_proposals_from_scan` to `ScanPipeline`.
- `src/remediation/context.rs` - Delegated `scan_paths` to `ScanPipeline` and removed all `crate::cli` imports/references.
- `src/lsp/handler.rs` - Delegated `analyze_text_with_cache` to `ScanPipeline::analyze_source_files`.
- `tests/integration/us3_flowscope_fix.rs` - Added `test_flowscope_fix_honors_inline_ignore_suppression` and `test_flowscope_fix_deduplicates_findings_at_same_sink_line`.

## Decisions Made
- Provided `ScanPipeline::analyze_source_files` accepting `in_memory_cache: Option<&mut SummaryMap>` so both interactive in-memory callers (`LspHandler`) and disk-cached batch callers (`ScanPipeline::execute`) share the exact same index construction, taint propagation, deduplication, and suppression filtering pipeline.
- Publicly re-exported `collect_python_files`, `collect_source_files`, and `compute_package_roots` in `src/cli/mod.rs` from `src/engine/pipeline.rs` for backward compatibility while moving ownership to `engine::pipeline`.

## Deviations from Plan

None - plan executed exactly as written.

## Issues Encountered
None.

## User Setup Required
None - no external service configuration required.

## Next Phase Readiness
- Phase 1 (`01-01`, `01-02`, `01-03`) is complete with all 4 P0 requirements (`PIPE-01`, `SYNT-01`, `REMD-01`, `LSP-01`) verified.
- Ready for Phase 2 (`MOD-01`, `MOD-02`, `PERF-01`: Core Engine Modularity, Dynamic CWEs & SCC Performance).

---
*Phase: 01-critical-architectural-correctness-fixes-p0*
*Completed: 2026-10-16*

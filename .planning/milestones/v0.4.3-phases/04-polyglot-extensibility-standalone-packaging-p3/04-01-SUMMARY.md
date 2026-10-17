---
phase: 04-polyglot-extensibility-standalone-packaging-p3
plan: 01
subsystem: rules-loader-and-standalone-packaging
tags: [embedded-rules, include_str, standalone-binary, polyglot-rules]

# Dependency graph
requires:
  - phase: 01-03
    provides: "Unified ScanPipeline in src/engine/pipeline.rs"
  - phase: 03-01
    provides: "Consolidated MITRE taxonomy mapper backed by rules/mappings/mitre.json"
provides:
  - "Compile-time embedded Python, JavaScript/TypeScript, and Go rule packs, invariant rules, and mitre.json via include_str! in src/rules/loader.rs"
  - "load_embedded_rules, load_embedded_rules_for_subdir, load_embedded_attack_mappings, load_embedded_invariant_rules, and load_cwe_attack_mappings in src/rules/"
  - "Automatic fallback to compile-time embedded rules, invariants, and MITRE mappings in load_rules, load_attack_mappings, load_invariant_rules, discover_and_load_models, and ScanPipeline::execute"
affects: [phase-04, rules, engine, cli]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Compile-time YAML/JSON asset embedding via include_str! with automatic fallback when default rule paths are absent on disk"

key-files:
  created: []
  modified:
    - src/rules/loader.rs
    - src/rules/mod.rs
    - src/engine/pipeline.rs
    - src/cli/mod.rs

key-decisions:
  - "Embedded all 17 Python rule files, 10 JavaScript rule files, 9 Go rule files, 5 invariant rule files, and rules/mappings/mitre.json in deterministic sorted order via include_str! so load_embedded_rules() produces an identical RuleSet to on-disk load_rules(Path::new(\"rules\"))"
  - "Matched normalized trailing path components ('rules', 'rules/python', 'rules/javascript', 'rules/go', 'rules/golang') in default_embedded_subdir_for_path when !dir.exists() so standalone binaries and temporary directory sandboxes seamlessly fall back to embedded rules while still returning RuleLoadError for arbitrary non-existent custom paths"

patterns-established:
  - "Default rule, invariant, and MITRE mapping paths automatically fall back to compile-time embedded assets when absent on disk"

requirements-completed:
  - EXT-01

coverage:
  - id: D1
    description: "Embed default YAML rule packs, invariants, and mitre.json via include_str! and wire fallback in src/rules/, src/cli/, and src/engine/pipeline.rs"
    requirement: EXT-01
    verification:
      - kind: unit
        ref: "src/rules/loader.rs#tests::test_load_embedded_rules_and_subdirs"
        status: pass
      - kind: unit
        ref: "src/rules/loader.rs#tests::test_load_rules_fallback_in_temp_dir_without_on_disk_rules"
        status: pass
      - kind: integration
        ref: "src/engine/pipeline.rs#tests::test_scan_pipeline_standalone_without_on_disk_rules_dir"
        status: pass
    human_judgment: false

# Metrics
duration: 8min
completed: 2026-10-16
status: complete
---

# Phase 4 Plan 01: Compile-Time Embedded Rule Packs & Standalone Fallback Summary

**Embedded all built-in Python, JavaScript/TypeScript, and Go YAML detection rule packs, security invariant packs, and `rules/mappings/mitre.json` at compile time via `include_str!` with automatic fallback in `load_rules`, `load_attack_mappings` (`load_cwe_attack_mappings`), `load_invariant_rules`, `discover_and_load_models`, and `ScanPipeline::execute` (`EXT-01`).**

## Performance

- **Duration:** 8 min
- **Started:** 2026-10-17T01:43:40Z
- **Completed:** 2026-10-17T01:51:30Z
- **Tasks:** 2
- **Files modified:** 4

## Accomplishments
- Embedded all 17 `rules/python/*.yaml`, 10 `rules/javascript/*.yaml`, 9 `rules/go/*.yaml`, 5 `rules/invariants/*.yaml`, and `rules/mappings/mitre.json` files at compile time in [`src/rules/loader.rs`](src/rules/loader.rs).
- Implemented [`load_embedded_rules`](src/rules/loader.rs), [`load_embedded_rules_for_subdir`](src/rules/loader.rs), [`load_embedded_attack_mappings`](src/rules/loader.rs), [`load_embedded_invariant_rules`](src/rules/loader.rs), and [`load_cwe_attack_mappings`](src/rules/loader.rs) and re-exported them from [`src/rules/mod.rs`](src/rules/mod.rs).
- Updated [`load_rules`](src/rules/loader.rs), [`load_attack_mappings`](src/rules/loader.rs), [`load_invariant_rules`](src/rules/loader.rs), [`discover_and_load_models`](src/rules/loader.rs), [`ScanPipeline::execute`](src/engine/pipeline.rs), and [`run_coverage`](src/cli/mod.rs) to fall back to compile-time embedded rules when default rule directories are absent on disk.
- Added unit and integration tests verifying standalone embedded rule loading and polyglot `ScanPipeline` execution across Python, TypeScript, and Go without an on-disk `rules/` directory.

## Task Commits

Each task was committed atomically:

1. **Task 1: Embed default YAML rule packs, invariants, and mitre.json via include_str! and wire fallback in src/rules/ (EXT-01)** - `755b29f` (feat)
2. **Task 2: Add unit and integration tests for standalone embedded rules and ScanPipeline execution without on-disk rules/ (EXT-01)** - `55e1729` (feat)

## Files Created/Modified
- `src/rules/loader.rs` - Added compile-time embedded rule/invariant/MITRE constants, `load_embedded_rules`, `load_embedded_rules_for_subdir`, `load_cwe_attack_mappings`, automatic fallback in `load_rules` / `load_attack_mappings` / `load_invariant_rules` / `discover_and_load_models`, and unit tests.
- `src/rules/mod.rs` - Re-exported `load_cwe_attack_mappings`, `load_embedded_attack_mappings`, `load_embedded_invariant_rules`, `load_embedded_rules`, and `load_embedded_rules_for_subdir`.
- `src/engine/pipeline.rs` - Allowed `ScanPipeline::execute` to invoke `load_attack_mappings` and `load_invariant_rules` for default paths even when absent on disk, and added standalone integration test `test_scan_pipeline_standalone_without_on_disk_rules_dir`.
- `src/cli/mod.rs` - Updated `run_coverage` to allow embedded fallback when default `mappings_path` or `invariants_dir` is absent on disk.

## Decisions Made
- Ordered embedded language rule packs (`go`, `javascript`, `python`) in `load_embedded_rules()` to match the lexicographical path sorting of `load_rules(Path::new("rules"))` on disk.
- Matched normalized trailing path segments (`[.., "rules"]`, `[.., "rules", "python"]`, `[.., "rules", "javascript"]`, `[.., "rules", "go" | "golang"]`) in `default_embedded_subdir_for_path` when `!dir.exists()` so both relative default paths and sandboxed paths fall back to embedded rules while custom non-existent directories still return `Err(RuleLoadError)`.

## Deviations from Plan

None - plan executed exactly as written.

## Issues Encountered
None.

## User Setup Required
None - no external service configuration required.

## Next Phase Readiness
- Ready for Plan `04-02` (`EXT-02`: Cross-file `ClassHierarchyIndex`, `ClassIndex`, and `ClassSchemaIndex` propagation via `NamingEnvironment` and TypeScript DTO class/interface schema extraction).

---
*Phase: 04-polyglot-extensibility-standalone-packaging-p3*
*Completed: 2026-10-16*

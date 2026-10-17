---
phase: 03-maintainability-dry-consolidation-sandbox-hardening-p2
plan: 01
subsystem: ir-and-report
tags: [tree-sitter-comments, suppressions, mitre-taxonomy, dry-consolidation]

# Dependency graph
requires:
  - phase: 01-03
    provides: "Unified ScanPipeline suppression filtering in src/engine/pipeline.rs"
  - phase: 02-02
    provides: "Modular engine propagation and summary convergence"
provides:
  - "Unified Tree-sitter CST comment suppression extractor (SuppressedRule, Suppression, parse_suppression_directive, extract_suppressions_from_tree, extract_comment_suppressions_map) in src/ir/mod.rs"
  - "Python, JS/TS, and Go parsers wired to crate::ir::extract_comment_suppressions_map with zero raw-text line.find('//') or line.find('#') suppression scanners"
  - "Canonical MitreMapper and MitreEntry in src/report/mitre.rs backed by rules/mappings/mitre.json"
  - "src/report/pr.rs delegated to crate::report::mitre with zero duplicate hardcoded taxonomy match tables"
affects: [phase-03, ir, report, rules]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Tree-sitter CST comment node traversal (comment, line_comment, block_comment) instead of line.find('//') / line.find('#') raw string scanning"
    - "Process-wide OnceLock<MitreMapper> initialized from rules/mappings/mitre.json for zero-duplication taxonomy citation lookup"

key-files:
  created:
    - src/report/mitre.rs
  modified:
    - src/ir/mod.rs
    - src/ir/parser.rs
    - src/ir/javascript.rs
    - src/ir/golang.rs
    - src/rules/model.rs
    - rules/mappings/mitre.json
    - src/report/mod.rs
    - src/report/pr.rs
    - src/sarif/serialize.rs
    - tests/integration/test_pr_generation.rs

key-decisions:
  - "Used Tree-sitter TreeCursor traversal over comment, line_comment, and block_comment CST nodes in src/ir/mod.rs so URLs ('https://...') and string literals containing '# flowscope: ignore' or '// flowscope: ignore' are never misclassified as suppressions, while trailing comments on lines containing URLs are accurately extracted"
  - "Extended CweAttackMapping in src/rules/model.rs and rules/mappings/mitre.json with optional attack_name, atlas_name, owasp_category, and owasp_url fields so MitreMapper in src/report/mitre.rs serves both SARIF/report mappings and PR markdown citations from a single canonical JSON source"

patterns-established:
  - "All language frontends extract inline suppressions exclusively via crate::ir::extract_comment_suppressions_map(root, source)"
  - "All CWE/CAPEC/ATT&CK/ATLAS/OWASP citations resolve through crate::report::mitre::MitreMapper::global()"

requirements-completed:
  - DRY-01
  - DRY-02

coverage:
  - id: D1
    description: "Unified Tree-sitter CST comment suppression extractor in src/ir/mod.rs wired into Python, JS/TS, and Go parsers"
    requirement: DRY-01
    verification:
      - kind: unit
        ref: "src/ir/mod.rs#tests::test_python_string_literal_with_hash_ignore_is_not_suppression_but_trailing_comment_is"
        status: pass
      - kind: unit
        ref: "src/ir/mod.rs#tests::test_js_and_ts_url_string_literal_does_not_shadow_trailing_suppression_comment"
        status: pass
      - kind: unit
        ref: "src/ir/mod.rs#tests::test_golang_url_string_literal_and_trailing_suppression_comment"
        status: pass
    human_judgment: false
  - id: D2
    description: "Canonical MitreMapper in src/report/mitre.rs backed by rules/mappings/mitre.json and wired into src/report/pr.rs"
    requirement: DRY-02
    verification:
      - kind: unit
        ref: "src/report/mitre.rs#tests::test_mitre_mapper_resolves_all_26_cwes"
        status: pass
      - kind: unit
        ref: "src/report/mitre.rs#tests::test_mitre_mapper_atlas_and_owasp_citations"
        status: pass
      - kind: integration
        ref: "tests/integration/test_pr_generation.rs#test_taxonomy_citations_and_languages"
        status: pass
    human_judgment: false

# Metrics
duration: 9min
completed: 2026-10-16
status: complete
---

# Phase 3 Plan 01: CST Comment Suppression Unification & MITRE Taxonomy Consolidation Summary

**Unified inline comment suppression parsing across Python, JS/TS, and Go via Tree-sitter CST comment nodes in `src/ir/mod.rs` (`DRY-01`), and consolidated duplicate hardcoded MITRE/OWASP lookup tables in `src/report/pr.rs` into `src/report/mitre.rs` backed by `rules/mappings/mitre.json` (`DRY-02`).**

## Performance

- **Duration:** 9 min
- **Started:** 2026-10-17T01:14:30Z
- **Completed:** 2026-10-17T01:23:45Z
- **Tasks:** 2
- **Files modified:** 11 (1 created, 10 modified)

## Accomplishments
- Added [`SuppressedRule`](src/ir/mod.rs), [`Suppression`](src/ir/mod.rs), [`parse_suppression_directive`](src/ir/mod.rs), [`extract_suppressions_from_tree`](src/ir/mod.rs), and [`extract_comment_suppressions_map`](src/ir/mod.rs) to walk Tree-sitter `comment`, `line_comment`, and `block_comment` CST nodes across all supported languages (`DRY-01`).
- Replaced the three duplicated line-based `extract_*_comment_suppressions` functions in [`src/ir/parser.rs`](src/ir/parser.rs), [`src/ir/javascript.rs`](src/ir/javascript.rs), and [`src/ir/golang.rs`](src/ir/golang.rs) with `crate::ir::extract_comment_suppressions_map(root, source)`, eliminating false suppression matches inside string literals and fixing shadowed trailing comments on lines containing `"https://..."` URLs.
- Extended [`CweAttackMapping`](src/rules/model.rs) and [`rules/mappings/mitre.json`](rules/mappings/mitre.json) with optional `attack_name`, `atlas_name`, `owasp_category`, and `owasp_url` metadata (`DRY-02`).
- Created [`src/report/mitre.rs`](src/report/mitre.rs) providing [`MitreMapper`](src/report/mitre.rs) and [`MitreEntry`](src/report/mitre.rs) backed by `rules/mappings/mitre.json`, and refactored [`src/report/pr.rs`](src/report/pr.rs) to delegate `resolve_capec`, `resolve_attack`, `resolve_atlas`, and `resolve_owasp` to `crate::report::mitre`.

## Task Commits

Each task was committed atomically:

1. **Task 1: Create unified Tree-sitter CST comment suppression extractor in src/ir/mod.rs and wire Python, JS/TS, and Go parsers (DRY-01)** - `328ec69` (refactor)
2. **Task 2: Consolidate duplicate MITRE lookup tables in src/report/pr.rs into src/report/mitre.rs backed by rules/mappings/mitre.json (DRY-02)** - `60d8ea6` (refactor)

## Files Created/Modified
- `src/ir/mod.rs` - Added unified CST suppression types (`SuppressedRule`, `Suppression`), `parse_suppression_directive`, `extract_suppressions_from_tree`, `extract_comment_suppressions_map`, and polyglot unit tests.
- `src/ir/parser.rs` - Replaced `extract_comment_suppressions` with `crate::ir::extract_comment_suppressions_map(root, source)`.
- `src/ir/javascript.rs` - Replaced `extract_js_comment_suppressions` with `crate::ir::extract_comment_suppressions_map(root, source)`.
- `src/ir/golang.rs` - Replaced `extract_go_comment_suppressions` with `crate::ir::extract_comment_suppressions_map(root, source)`.
- `src/rules/model.rs` - Extended `CweAttackMapping` with optional `attack_name`, `atlas_name`, `owasp_category`, and `owasp_url` fields and derived `Default`.
- `rules/mappings/mitre.json` - Enriched all 26 CWE mappings with canonical ATT&CK/ATLAS technique names and OWASP Top 10 categories/URLs.
- `src/report/mitre.rs` - Created `MitreMapper`, `MitreEntry`, and `resolve_capec`/`resolve_attack`/`resolve_atlas`/`resolve_owasp` backed by `rules/mappings/mitre.json`.
- `src/report/mod.rs` - Registered `pub mod mitre;` and updated test `CweAttackMapping` struct literal.
- `src/report/pr.rs` - Re-exported citation types and resolution functions from `crate::report::mitre` and deleted 260 lines of duplicate `match cwe_id` lookup tables.
- `src/sarif/serialize.rs` - Added `..Default::default()` to test `CweAttackMapping` struct literal.
- `tests/integration/test_pr_generation.rs` - Updated CWE-094 CAPEC URL assertion to canonical `CAPEC-242` (`242.html`).

## Decisions Made
- Traversed all CST nodes (including unnamed/extra comment nodes) via `tree_sitter::TreeCursor` in `extract_suppressions_from_tree` and determined `is_standalone_line` by checking whether the line prefix before `node.start_position().column` is whitespace-only, enabling next-line standalone comment suppressions consistently across Python, JS/TS, and Go.
- Stored `OnceLock<HashMap<String, MitreEntry>>` in `src/report/mitre.rs` so `MitreMapper` lends `&'static str` references for `CapecCitation`, `AttackCitation`, `AtlasCitation`, and `OwaspCitation`, preserving exact API compatibility with `src/report/pr.rs` without unsafe code or heap leaks.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 3 - Blocking] Added `#[derive(Default)]` to `CweAttackMapping` and `..Default::default()` to test struct literals in `src/report/mod.rs` and `src/sarif/serialize.rs`**
- **Found during:** Task 2 (extending `CweAttackMapping` in `src/rules/model.rs`)
- **Issue:** Two unit tests (`src/report/mod.rs:369` and `src/sarif/serialize.rs:548`) constructed `CweAttackMapping` struct literals directly and needed default values for the new optional fields.
- **Fix:** Derived `Default` on `CweAttackMapping` and added `..Default::default()` to both test struct literals.
- **Files modified:** `src/rules/model.rs`, `src/report/mod.rs`, `src/sarif/serialize.rs`
- **Verification:** `cargo test --lib` and `cargo clippy --all-targets -- -D warnings` pass with 0 warnings.
- **Committed in:** `60d8ea6`

---

**Total deviations:** 1 auto-fixed (1 blocking test struct literal update)
**Impact on plan:** Minimal and required for compilation of existing unit tests when extending `CweAttackMapping`.

## Issues Encountered
None.

## User Setup Required
None - no external service configuration required.

## Next Phase Readiness
- Ready for Plan `03-02` (`SNDX-01`: Remediation sandbox relative path preservation & `src/git/mod.rs` `TempDir` + `--` argument hardening).

---
*Phase: 03-maintainability-dry-consolidation-sandbox-hardening-p2*
*Completed: 2026-10-16*

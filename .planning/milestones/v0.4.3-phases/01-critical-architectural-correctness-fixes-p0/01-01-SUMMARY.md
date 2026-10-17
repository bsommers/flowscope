---
phase: 01-critical-architectural-correctness-fixes-p0
plan: 01
subsystem: ir-and-lsp
tags: [tree-sitter, syntax-validation, lsp, summary-cache, polyglot]

# Dependency graph
requires: []
provides:
  - "Tree-sitter root.has_error() syntax error rejection in parse_javascript_file and parse_golang_file"
  - "Polyglot check_syntax verification gate in remediation::verify covering Python, JS, TS, TSX, and Go"
  - "In-memory SummaryMap and compute_summaries_in_memory entry point in engine::summary"
  - "LspHandler default polyglot rule loading (rules/), in-memory summary caching, and // comment quick-fix actions for .go/.mjs/.cjs"
  - "32 MiB MAX_LSP_MESSAGE_BYTES frame allocation guard in lsp::read_message"
affects: [01-02-PLAN, phase-02, remediation, lsp]

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "In-memory SummaryMap fixed-point solver separated from filesystem persistence"
    - "Tree-sitter root.has_error() fail-closed syntax validation across all language frontends"

key-files:
  created: []
  modified:
    - src/ir/javascript.rs
    - src/ir/golang.rs
    - src/remediation/verify.rs
    - src/engine/summary.rs
    - src/lsp/handler.rs
    - src/lsp/mod.rs
    - tests/integration/test_lsp_integration.rs
    - tests/contract/test_lsp_server.rs

key-decisions:
  - "Separated compute_summaries_in_memory from disk I/O in src/engine/summary.rs so LspHandler can reuse interprocedural function summaries across keystrokes via Option<SummaryMap> without touching /tmp/summary-cache.json"
  - "Enforced root.has_error() checks immediately after tree-sitter parsing in both JS/TS and Go frontends to match Python parser behavior and prevent malformed LLM patches from passing check_syntax"
  - "Capped LSP Content-Length header allocation at 32 MiB (MAX_LSP_MESSAGE_BYTES) before buffer allocation"

patterns-established:
  - "Polyglot syntax gate: all language frontends must reject tree.root_node().has_error() with ParseError"
  - "Zero-disk interactive analysis: LSP handlers must use compute_summaries_in_memory rather than filesystem cache directories"

requirements-completed:
  - SYNT-01
  - LSP-01

coverage:
  - id: D1
    description: "parse_javascript_file and parse_golang_file return Err(ParseError) when tree.root_node().has_error() is true"
    requirement: SYNT-01
    verification:
      - kind: unit
        ref: "src/ir/javascript.rs#tests::test_parse_javascript_rejects_syntax_error"
        status: pass
      - kind: unit
        ref: "src/ir/javascript.rs#tests::test_parse_typescript_rejects_syntax_error"
        status: pass
      - kind: unit
        ref: "src/ir/golang.rs#tests::test_parse_golang_rejects_syntax_error"
        status: pass
    human_judgment: false
  - id: D2
    description: "remediation::verify::check_syntax rejects malformed Python, JavaScript, TypeScript, TSX, and Go source code"
    requirement: SYNT-01
    verification:
      - kind: unit
        ref: "src/remediation/verify.rs#tests::test_check_syntax_rejects_malformed_polyglot_inputs"
        status: pass
      - kind: unit
        ref: "src/remediation/verify.rs#tests::test_check_syntax_accepts_valid_polyglot_inputs"
        status: pass
    human_judgment: false
  - id: D3
    description: "LspHandler loads polyglot rules by default, caches summaries in memory via Option<SummaryMap>, and emits // flowscope: ignore for JS/TS/Go and # flowscope: ignore for Python"
    requirement: LSP-01
    verification:
      - kind: integration
        ref: "tests/integration/test_lsp_integration.rs#test_lsp_handler_default_polyglot_rules_and_in_memory_cache"
        status: pass
      - kind: integration
        ref: "tests/integration/test_lsp_integration.rs#test_lsp_handler_go_and_mjs_and_python_code_action_prefixes"
        status: pass
    human_judgment: false
  - id: D4
    description: "lsp::read_message rejects Content-Length frames exceeding 32 MiB before allocation"
    requirement: LSP-01
    verification:
      - kind: integration
        ref: "tests/contract/test_lsp_server.rs#test_lsp_read_message_rejects_oversized_frame"
        status: pass
    human_judgment: false

# Metrics
duration: 6min
completed: 2026-10-16
status: complete
---

# Phase 1 Plan 01: Tree-Sitter Syntax Validation & LSP Hardening Summary

**Enforced Tree-sitter `root.has_error()` syntax validation across JS/TS and Go parsers (`SYNT-01`) and hardened `LspHandler` with polyglot rule loading, `.go`/`.mjs`/`.cjs` suppression code actions, in-memory `SummaryMap` caching, and a 32 MiB JSON-RPC frame cap (`LSP-01`).**

## Performance

- **Duration:** 6 min
- **Started:** 2026-10-16T22:13:15Z
- **Completed:** 2026-10-16T22:19:00Z
- **Tasks:** 2
- **Files modified:** 8

## Accomplishments
- Added `root.has_error()` syntax validation gates to [`parse_javascript_file`](file:///home/bill/src/flowscope/src/ir/javascript.rs) and [`parse_golang_file`](file:///home/bill/src/flowscope/src/ir/golang.rs), plus explicit `"go"` dispatch in [`check_syntax`](file:///home/bill/src/flowscope/src/remediation/verify.rs) so malformed JS/TS/Go LLM patches are rejected during sandbox verification.
- Extracted [`compute_summaries_in_memory`](file:///home/bill/src/flowscope/src/engine/summary.rs) and [`SummaryMap`](file:///home/bill/src/flowscope/src/engine/summary.rs) so [`LspHandler`](file:///home/bill/src/flowscope/src/lsp/handler.rs) caches interprocedural function summaries in memory (`Option<SummaryMap>`) without reading or writing `/tmp/summary-cache.json`.
- Updated [`LspHandler::new`](file:///home/bill/src/flowscope/src/lsp/handler.rs) to load polyglot rules from `rules/` by default (resolving `mappings/mitre.json` and `invariants` whether given `rules` or `rules/python`) and updated [`LspHandler::code_actions`](file:///home/bill/src/flowscope/src/lsp/handler.rs) to emit `// flowscope: ignore` for `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, and `.go`.
- Added `MAX_LSP_MESSAGE_BYTES` (32 MiB) guard in [`read_message`](file:///home/bill/src/flowscope/src/lsp/mod.rs) to reject oversized `Content-Length` headers with `ErrorKind::InvalidData` before buffer allocation.

## Task Commits

Each task was committed atomically:

1. **Task 1: Enforce Tree-sitter root.has_error() in JS/TS and Go parsers and verify check_syntax (SYNT-01)** - `032c2c5` (fix)
2. **Task 2: Fix LSP polyglot rules, Go suppression actions, in-memory summary cache, and 32 MiB frame limit (LSP-01)** - `07ebac4` (fix)

## Files Created/Modified
- `src/ir/javascript.rs` - Added `root.has_error()` check in `parse_javascript_file` and unit tests for broken JS/TS syntax rejection.
- `src/ir/golang.rs` - Added `root.has_error()` check in `parse_golang_file` and unit test for broken Go syntax rejection.
- `src/remediation/verify.rs` - Added `"go"` branch to `check_syntax` and polyglot syntax validation unit tests.
- `src/engine/summary.rs` - Exported `SummaryMap` and `compute_summaries_in_memory` for zero-disk summary computation.
- `src/lsp/handler.rs` - Switched default rules path to `rules`, added `summary_cache: Option<SummaryMap>`, removed `/tmp` cache usage, and added `.go`/`.mjs`/`.cjs` `//` comment prefix handling.
- `src/lsp/mod.rs` - Added `MAX_LSP_MESSAGE_BYTES` (32 MiB) check in `read_message`.
- `tests/integration/test_lsp_integration.rs` - Added integration tests for default polyglot rule loading, in-memory summary caching, and `.go`/`.mjs`/`.cjs`/`.py` code action comment prefixes.
- `tests/contract/test_lsp_server.rs` - Added contract test verifying `read_message` rejects frames exceeding 32 MiB.

## Decisions Made
- Separated `compute_summaries_in_memory` from filesystem persistence in `src/engine/summary.rs` so `compute_summaries_with_budget` delegates to it while `LspHandler` operates purely in memory.
- Checked both `rules_dir.join(...)` and `parent_dir.join(...)` for `mappings/mitre.json` and `invariants` in `LspHandler::new` so callers passing either `Some(Path::new("rules/python"))` or `None` (`Path::new("rules")`) resolve MITRE mappings and invariant rules seamlessly.

## Deviations from Plan

None - plan executed exactly as written.

## Issues Encountered
None.

## User Setup Required
None - no external service configuration required.

## Next Phase Readiness
- Ready for Plan `01-02` (`PIPE-01` unified `ScanPipeline` extraction and `REMD-01` structured JSON patch parsing across LLM providers).
- Note: while writing `01-01-SUMMARY.md`, full `cargo test` run revealed whether any legacy test fixtures had unintentional syntax errors in JS/TS/Go files (verified below).

---
*Phase: 01-critical-architectural-correctness-fixes-p0*
*Completed: 2026-10-16*

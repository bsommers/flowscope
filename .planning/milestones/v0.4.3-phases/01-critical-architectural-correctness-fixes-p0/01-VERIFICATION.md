---
status: passed
phase: 01-critical-architectural-correctness-fixes-p0
verified: 2026-10-16
score: 15/15 must-haves verified
requirements_verified:
  - PIPE-01
  - SYNT-01
  - REMD-01
  - LSP-01
---

# Phase 01 Verification Report: Critical Architectural & Correctness Fixes (P0)

**Phase Goal:** Eliminate duplicated scan pipelines and circular module dependencies while fixing polyglot syntax validation, LLM provider patch parsing, and LSP polyglot correctness.  
**Status:** `passed` (15/15 must-have truths verified, 4/4 requirement IDs accounted for)

## Requirement Cross-Reference (`REQUIREMENTS.md` vs Plan Frontmatter)

| Requirement ID | Plan | Description | Status | Evidence |
|----------------|------|-------------|--------|----------|
| `SYNT-01` | `01-01-PLAN.md` | Enforce Tree-sitter syntax validation (`tree.root_node().has_error()`) in `src/ir/javascript.rs::parse_javascript_file` and `src/ir/golang.rs::parse_golang_file` so `remediation::verify::check_syntax` rejects syntactically malformed JS/TS and Go LLM patches. | Passed | `src/ir/javascript.rs:52-57`, `src/ir/golang.rs:35-40`, `src/remediation/verify.rs:396-404`, unit tests in `ir::javascript::tests`, `ir::golang::tests`, `remediation::verify::tests` |
| `LSP-01` | `01-01-PLAN.md` | Update `LspHandler` in `src/lsp/handler.rs` and `src/lsp/mod.rs` to load polyglot rules (`rules/`), emit `// flowscope: ignore` for `.go` quick-fix code actions, cap `Content-Length` header allocation at 32 MiB, and hold summary caches in memory instead of writing `/tmp/summary-cache.json` on every keystroke. | Passed | `src/engine/summary.rs:93-100`, `src/lsp/handler.rs:25,29-63,124-133,193-207`, `src/lsp/mod.rs:15,45-52`, `tests/integration/test_lsp_integration.rs`, `tests/contract/test_lsp_server.rs` |
| `REMD-01` | `01-02-PLAN.md` | Implement structured JSON patch response parsing (`Vec<FilePatchCandidate>`) in `src/remediation/provider/mod.rs` across `openai`, `anthropic`, `gemini`, and `ollama` providers, replacing the stub `unparsed_response_error`. | Passed | `src/remediation/provider/mod.rs:117-212`, `openai.rs:23-31`, `anthropic.rs:23-32`, `gemini.rs:23-35`, `ollama.rs:25-31`, zero matches for `unparsed_response_error` across `src/` |
| `PIPE-01` | `01-03-PLAN.md` | Extract a unified `ScanPipeline` in `src/engine/` (and move `collect_python_files` / `compute_package_roots` out of `src/cli/mod.rs`) so `cli`, `fix`, `remediation`, and `lsp` share a single pipeline that consistently applies finding deduplication and `# flowscope: ignore` suppressions without circular dependencies (`cli` <-> `remediation`). | Passed | `src/engine/pipeline.rs:19-396`, `src/cli/mod.rs:21-23,355-366`, `src/cli/fix.rs:353-358`, `src/remediation/context.rs:189-202`, `src/lsp/handler.rs:124-133`, zero `crate::cli` references in `src/remediation/`, `tests/integration/us3_flowscope_fix.rs` |

## Must-Haves Verification Matrix

### Plan `01-01` (`SYNT-01`, `LSP-01`)

1. **`parse_javascript_file` and `parse_golang_file` return `Err(ParseError)` when `tree.root_node().has_error()` is true** — **VERIFIED** (`src/ir/javascript.rs:53-57`, `src/ir/golang.rs:36-40`).
2. **`remediation::verify::check_syntax` rejects malformed JavaScript, TypeScript, and Go source code** — **VERIFIED** (`src/remediation/verify.rs:396-404`, `test_check_syntax_rejects_malformed_polyglot_inputs`).
3. **`LspHandler::new(None)` loads polyglot rules from `rules/` across Python, JS/TS, and Go** — **VERIFIED** (`src/lsp/handler.rs:29-56`, `test_lsp_handler_default_polyglot_rules_and_in_memory_cache`).
4. **`LspHandler::code_actions` emits `// flowscope: ignore` for `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, and `.go` files, and `# flowscope: ignore` for `.py` files** — **VERIFIED** (`src/lsp/handler.rs:193-207`, `test_lsp_handler_go_and_mjs_and_python_code_action_prefixes`).
5. **`LspHandler` holds its interprocedural summary cache in memory (`Option<SummaryMap>`) instead of writing `/tmp/summary-cache.json`** — **VERIFIED** (`src/lsp/handler.rs:25,61,109-133`, `grep -rn '"/tmp"' src/lsp/` returns 0 matches).
6. **`read_message` in `src/lsp/mod.rs` rejects `Content-Length` frames exceeding 32 MiB (`33,554,432` bytes) before allocation** — **VERIFIED** (`src/lsp/mod.rs:15,45-52`, `test_lsp_read_message_rejects_oversized_frame`).

### Plan `01-02` (`REMD-01`)

7. **`parse_patch_candidates_from_text` parses raw JSON arrays `[...]`, object wrappers `{"patches": [...]}`, and markdown-fenced ```` ```json ... ``` ```` blocks into `Vec<FilePatchCandidate>`** — **VERIFIED** (`src/remediation/provider/mod.rs:117-171`).
8. **`OpenAiProvider`, `AnthropicProvider`, `GeminiProvider`, and `OllamaProvider` parse model output text into `LlmPatchResponse` with populated `Vec<FilePatchCandidate>`** — **VERIFIED** (`openai.rs:23-31`, `anthropic.rs:23-32`, `gemini.rs:23-35`, `ollama.rs:25-31`).
9. **`unparsed_response_error` is completely removed from `src/remediation/provider/`** — **VERIFIED** (`grep -rn "unparsed_response_error" src/` returns 0 matches).
10. **Malformed or empty LLM output returns a descriptive `Err(String)` instead of silently succeeding** — **VERIFIED** (`src/remediation/provider/mod.rs:152-170`, `rejects_empty_invalid_and_schema_mismatch_inputs`).

### Plan `01-03` (`PIPE-01`)

11. **A unified `ScanPipeline` in `src/engine/pipeline.rs` executes file discovery, IR parsing, index construction, summary computation, taint propagation, invariant checking, finding deduplication, and inline comment suppression filtering** — **VERIFIED** (`src/engine/pipeline.rs:19-396`).
12. **`src/remediation/` has zero imports from `crate::cli`** — **VERIFIED** (`grep -rn "crate::cli" src/remediation/` returns 0 matches).
13. **`collect_python_files` / `collect_source_files` and `compute_package_roots` live in `src/engine/pipeline.rs` and are re-exported in `src/cli/mod.rs`** — **VERIFIED** (`src/engine/pipeline.rs:312-343`, `src/cli/mod.rs:21-23`).
14. **`flowscope fix` and `remediation::context::scan_paths` honor `# flowscope: ignore` / `// flowscope: ignore` suppressions and finding deduplication identically to `flowscope scan`** — **VERIFIED** (`tests/integration/us3_flowscope_fix.rs`: `test_flowscope_fix_honors_inline_ignore_suppression`, `test_flowscope_fix_deduplicates_findings_at_same_sink_line`).
15. **`cli`, `fix`, `remediation`, and `lsp` all delegate their scan analysis to `src/engine/pipeline.rs`** — **VERIFIED** (`src/cli/mod.rs:356`, `src/cli/fix.rs:354`, `src/remediation/context.rs:196`, `src/lsp/handler.rs:125`).

## Automated Verification Run

- `cargo test`: **PASSED** (all unit, contract, and integration test suites green, 0 failures)
- `cargo clippy --all-targets -- -D warnings`: **PASSED** (0 warnings)

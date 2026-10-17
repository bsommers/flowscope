# Phase 1: Critical Architectural & Correctness Fixes (P0) - Context

**Gathered:** 2026-10-16
**Status:** Ready for planning
**Mode:** Auto-generated (Infrastructure/Architectural Remediation Phase)

<domain>
## Phase Boundary

Eliminate duplicated scan pipelines and circular module dependencies while fixing polyglot syntax validation, LLM provider patch parsing, and LSP polyglot correctness (`PIPE-01`, `SYNT-01`, `REMD-01`, `LSP-01`).

</domain>

<decisions>
## Implementation Decisions

### Scan Pipeline & Circular Dependency (`PIPE-01`)
- Extract a unified `ScanPipeline` in `src/engine/pipeline.rs` (exported from `src/engine/mod.rs`) that encapsulates source file discovery, package root computation, IR parsing, `NamingEnvironment` construction, `compute_summaries_with_budget`, `CallGraph` construction, `ClassHierarchyIndex`/`ClassIndex`/`ClassSchemaIndex`/`ModuleExportMap`/`RouteIndex`/`DecoratorRegistry` construction, `propagate_taint_with_index`, finding deduplication (`deduplicate_findings`), and `# flowscope: ignore` suppression filtering.
- Move `collect_python_files` and `compute_package_roots` out of `src/cli/mod.rs` into `src/engine/pipeline.rs` (or `src/ir/discovery.rs` re-exported by `cli` and `engine`) so `src/remediation/context.rs` and `src/remediation/verify.rs` have zero imports from `crate::cli`.
- Refactor `src/cli/mod.rs`, `src/cli/fix.rs`, `src/remediation/context.rs`, and `src/lsp/handler.rs` to use `ScanPipeline` so `flowscope fix` and `remediation` honor `# flowscope: ignore` suppressions and finding deduplication identically to `flowscope scan`.

### Polyglot Syntax Validation (`SYNT-01`)
- In `src/ir/javascript.rs::parse_javascript` and `src/ir/golang.rs::parse_golang`, check `if tree.root_node().has_error() { return Err(anyhow::anyhow!("... syntax error in {}", path.display())); }` matching `src/ir/python.rs`.
- Audit all existing JS/TS and Go test fixtures to ensure no valid test fixture contains accidental syntax errors; add unit tests in `src/remediation/verify.rs` proving `check_syntax` rejects malformed JS, TS, and Go code.

### LLM Remediation Provider Parsing (`REMD-01`)
- Implement `parse_patch_candidates_from_text(raw_text: &str) -> Result<Vec<FilePatchCandidate>>` in `src/remediation/provider/mod.rs` that strips optional markdown code fences (` ```json ... ``` `) and deserializes either `{ "patches": [...] }` or `[...]` into `Vec<FilePatchCandidate>`.
- Wire `openai.rs`, `anthropic.rs`, `gemini.rs`, and `ollama.rs` to extract the provider-specific response text field (`choices[0].message.content`, `content[0].text`, `candidates[0].content.parts[0].text`, `response`) and parse via `parse_patch_candidates_from_text`.
- Remove the dead `unparsed_response_error` stub and add unit tests covering direct JSON arrays, `{ "patches": [...] }` wrappers, markdown-fenced JSON, and malformed responses.

### LSP Polyglot & Memory Hardening (`LSP-01`)
- Update `src/lsp/handler.rs` default rule path from `"rules/python"` to `"rules"` so JS/TS and Go files receive live diagnostics in the IDE.
- Select comment suppression prefix by file extension in `src/lsp/handler.rs::code_actions_for` (`// flowscope: ignore` for `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.go`; `# flowscope: ignore` for `.py`).
- Hold the interprocedural `SummaryMap` in memory inside `LspHandler` instead of writing `/tmp/summary-cache.json` on every `didOpen`/`didChange`.
- Cap `Content-Length` header allocation in `src/lsp/mod.rs::read_message` at `32 * 1024 * 1024` (32 MiB) to prevent OOM on malformed frames.

### Claude's Discretion
- Exact struct and builder method names on `ScanPipeline` as long as existing public signatures in `src/cli/mod.rs` and `src/engine/mod.rs` remain backwards-compatible for integration tests.

</decisions>

<code_context>
## Existing Code Insights

### Reusable Assets
- `src/cli/mod.rs`: `run_scan_for_files_with_Cache`, `collect_python_files`, `compute_package_roots`, `deduplicate_findings`.
- `src/remediation/provider/mod.rs`: `FilePatchCandidate`, `PatchResponse` structs.
- `src/lsp/handler.rs` and `src/lsp/mod.rs`: JSON-RPC frame reader and `LspHandler`.

### Established Patterns
- `anyhow::Result<T>` with `.with_context(...)` for fallible operations.
- Inline `#[cfg(test)] mod tests` for unit verification alongside integration tests in `tests/`.

### Integration Points
- `src/engine/mod.rs`, `src/cli/mod.rs`, `src/cli/fix.rs`, `src/remediation/context.rs`, `src/remediation/verify.rs`, `src/remediation/provider/*.rs`, `src/ir/javascript.rs`, `src/ir/golang.rs`, `src/lsp/handler.rs`, `src/lsp/mod.rs`.

</code_context>

<specifics>
## Specific Ideas

Refer to `docs/ARCHITECTURE_REVIEW.md` sections P0.1, P0.2, P0.3, and P0.4 for exact file coordinates and line numbers.

</specifics>

<deferred>
## Deferred Ideas

None — all P0 items are in scope for Phase 1.

</deferred>

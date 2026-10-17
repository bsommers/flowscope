# Requirements: Flowscope Architecture Remediation & Hardening (v0.4.3)

**Defined:** 2026-10-16
**Core Value:** Deliver sub-25ms, zero-build interprocedural taint analysis with 100% SARIF dataflow trace fidelity and >85% precision across Python, JavaScript/TypeScript, and Go while upholding strict modular boundaries and zero-telemetry local execution.

## v1 Requirements

### Pipeline & Layering (`PIPE`)

- [x] **PIPE-01**: Extract a unified `ScanPipeline` in `src/engine/` (and move `collect_python_files` / `compute_package_roots` out of `src/cli/mod.rs`) so `cli`, `fix`, `remediation`, and `lsp` share a single pipeline that consistently applies finding deduplication and `# flowscope: ignore` suppressions without circular dependencies (`cli` <-> `remediation`).

### Syntax & Remediation Integrity (`SYNT`, `REMD`, `SNDX`)

- [x] **SYNT-01**: Enforce Tree-sitter syntax validation (`tree.root_node().has_error()`) in `src/ir/javascript.rs::parse_javascript` and `src/ir/golang.rs::parse_golang` so `remediation::verify::check_syntax` rejects syntactically malformed JS/TS and Go LLM patches.
- [x] **REMD-01**: Implement structured JSON patch response parsing (`Vec<FilePatchCandidate>`) in `src/remediation/provider/mod.rs` across `openai`, `anthropic`, `gemini`, and `ollama` providers, replacing the stub `unparsed_response_error`.
- [x] **SNDX-01**: Preserve sanitized relative file paths in `src/remediation/verify.rs::write_sandbox` (preventing same-basename file overwrites) and harden `src/git/mod.rs` with `tempfile::TempDir` RAII cleanup and `--` git path separators.

### LSP & Editor Integration (`LSP`)

- [x] **LSP-01**: Update `LspHandler` in `src/lsp/handler.rs` and `src/lsp/mod.rs` to load polyglot rules (`rules/`), emit `// flowscope: ignore` for `.go` quick-fix code actions, cap `Content-Length` header allocation at 32 MiB, and hold summary caches in memory instead of writing `/tmp/summary-cache.json` on every keystroke.

### Engine Modularity & Performance (`MOD`, `PERF`)

- [x] **MOD-01**: Bundle the 11 interprocedural index parameters into a cohesive `WorldIndex<'a>` / `AnalysisContext<'a>` struct and decompose `src/engine/propagate.rs` (2,438 LOC) into focused submodules (`context.rs`, `stmt.rs`, `expr.rs`, `collections.rs`, `calls.rs`, `finding.rs`).
- [x] **MOD-02**: Replace hardcoded `IN_SCOPE_CWES` arrays in `src/engine/propagate.rs` and `src/engine/summary.rs` with dynamic `RuleSet::active_cwes()` discovery so custom YAML rules with arbitrary CWE IDs propagate interprocedurally.
- [x] **PERF-01**: Traverse call-graph SCCs in reverse topological order (`petgraph::algo::tarjan_scc`) inside `src/engine/summary.rs::compute_summaries_with_budget` and precompute structural `u64` hashes on `FunctionIr` instead of calling `format!("{func:?}")` inside the summary convergence loop.

### Maintainability & DRY Consolidation (`DRY`)

- [x] **DRY-01**: Unify inline comment suppression parsing across Python, JS/TS, and Go in `src/ir/` using Tree-sitter comment nodes or string-aware scanning so `"//"` inside string literals (e.g., `"https://example.com"`) is never misclassified as a comment.
- [x] **DRY-02**: Consolidate duplicate hardcoded MITRE CWE/CAPEC/ATT&CK/ATLAS lookup tables in `src/report/pr.rs` with the canonical `rules/mappings/mitre.json` loader in `src/report/mitre.rs`.

### Extensibility & Polyglot Parity (`EXT`)

- [x] **EXT-01**: Embed default `rules/` YAML packs and `rules/mappings/mitre.json` into the binary at compile time as a fallback when no local `rules/` directory is present on disk.
- [x] **EXT-02**: Extend `ClassHierarchyIndex`, `ClassIndex`, and `ClassSchemaIndex` across file boundaries using `NamingEnvironment` FQNs and add TypeScript class/interface field schema extraction (`ClassFieldDefIr`) in `src/ir/javascript.rs`.

## v2 Requirements

### Advanced Interprocedural Precision

- **ADV-01**: Path-sensitive predicate narrowing across complex compound boolean guard clauses (`&&` / `||` / early-return negation chains).
- **ADV-02**: Incremental file-watcher daemon mode for background workspace re-indexing outside LSP sessions.

## Out of Scope

| Feature | Reason |
|---------|--------|
| Cloud telemetry or hosted LLM proxy | Violates Principle IV (Air-Gapped Local Execution) |
| External compiler/typechecker invocation (`tsc`, `gopls`, `mypy`) | Violates Principle II (Zero-Build & Sub-Second Latency) |
| Regex/text fallback scanners | Violates Principle I (Structural Matching Over Raw Text) |

## Traceability

| Requirement | Phase | Status |
|-------------|-------|--------|
| PIPE-01 | Phase 1 | Complete |
| SYNT-01 | Phase 1 | Complete |
| REMD-01 | Phase 1 | Complete |
| LSP-01 | Phase 1 | Complete |
| MOD-01 | Phase 2 | Complete |
| MOD-02 | Phase 2 | Complete |
| PERF-01 | Phase 2 | Complete |
| DRY-01 | Phase 3 | Complete |
| DRY-02 | Phase 3 | Complete |
| SNDX-01 | Phase 3 | Complete |
| EXT-01 | Phase 4 | Complete |
| EXT-02 | Phase 4 | Complete |

**Coverage:**

- v1 requirements: 12 total
- Mapped to phases: 12
- Unmapped: 0 ✓

---
*Requirements defined: 2026-10-16*
*Last updated: 2026-10-16 after initial definition*

# Milestones

## v0.4.3 Flowscope Architecture Remediation & Hardening (Shipped: 2026-10-17)

**Phases completed:** 4 phases, 9 plans, 19 tasks

**Key accomplishments:**

- Enforced Tree-sitter `root.has_error()` syntax validation across JS/TS and Go parsers (`SYNT-01`) and hardened `LspHandler` with polyglot rule loading, `.go`/`.mjs`/`.cjs` suppression code actions, in-memory `SummaryMap` caching, and a 32 MiB JSON-RPC frame cap (`LSP-01`).
- Implemented structured JSON patch candidate parsing (`parse_patch_candidates_from_text` and `parse_llm_patch_response`) in `src/remediation/provider/mod.rs` and wired `OpenAiProvider`, `AnthropicProvider`, `GeminiProvider`, and `OllamaProvider` to parse real model outputs (`REMD-01`).
- Extracted a unified `ScanPipeline` in `src/engine/pipeline.rs` and refactored `cli`, `fix`, `remediation`, and `lsp` to delegate to it (`PIPE-01`), eliminating 4x duplicated scan setup, breaking the `cli <-> remediation` circular dependency, and ensuring `flowscope fix` and AI remediation honor inline suppressions and finding deduplication.
- Replaced hardcoded `IN_SCOPE_CWES` engine loops with dynamic `RuleSet::active_cwes()` discovery (`MOD-02`) and optimized interprocedural summary computation using precomputed `u64` `FunctionIr::structural_hash()` keys and bottom-up `tarjan_scc` topological traversal (`PERF-01`).
- Introduced `WorldIndex<'a>` (`AnalysisContext<'a>`) to eliminate 11-argument parameter fan-out across the taint engine, wired `ScanPipeline` and `summary.rs` to `propagate_taint_with_world`, and decomposed the 2,439-line `src/engine/propagate.rs` monolith into 7 focused submodules (all <= 510 LOC) (`MOD-01`).
- Unified inline comment suppression parsing across Python, JS/TS, and Go via Tree-sitter CST comment nodes in `src/ir/mod.rs` (`DRY-01`), and consolidated duplicate hardcoded MITRE/OWASP lookup tables in `src/report/pr.rs` into `src/report/mitre.rs` backed by `rules/mappings/mitre.json` (`DRY-02`).
- Hardened `src/remediation/verify.rs::write_sandbox` to preserve sanitized relative directory paths and reject `..` traversal, and refactored `src/git/mod.rs` to use `tempfile::TempDir` RAII sandboxes and `"--"` argument separators across `git` subprocess invocations (`SNDX-01`).
- Embedded all built-in Python, JavaScript/TypeScript, and Go YAML detection rule packs, security invariant packs, and `rules/mappings/mitre.json` at compile time via `include_str!` with automatic fallback in `load_rules`, `load_attack_mappings` (`load_cwe_attack_mappings`), `load_invariant_rules`, `discover_and_load_models`, and `ScanPipeline::execute` (`EXT-01`).
- Extended `NamingEnvironment`, `ClassHierarchyIndex`, `ClassIndex`, and `ClassSchemaIndex` across file boundaries for Python, JS/TS, and Go imports, added TypeScript `class`/`interface`/`type`/decorator DTO schema extraction in `src/ir/javascript.rs` (`EXT-02`), and synchronized all living documentation for `v0.4.3`.

---

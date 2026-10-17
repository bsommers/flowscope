# Roadmap: Flowscope Architecture Remediation & Hardening (v0.4.3)

## Overview

This roadmap executes the four-phase architectural improvement plan from `docs/ARCHITECTURE_REVIEW.md` to elevate Flowscope from `A- (91/100)` to `A+ (98+/100)`. Phase 1 resolves critical correctness, pipeline duplication, syntax gate, LLM provider parsing, and LSP polyglot bugs (P0). Phase 2 refactors the core taint propagation engine into cohesive submodules around `WorldIndex<'a>`, eliminates hardcoded CWE lists, and optimizes summary convergence (P1). Phase 3 consolidates duplicate MITRE and suppression logic and hardens sandbox/git execution boundaries (P2). Phase 4 embeds default rule packs into the binary and extends class hierarchy and DTO schema resolution across files and TypeScript (P3).

## Phases

- [x] **Phase 1: Critical Architectural & Correctness Fixes (P0)** - Unify `ScanPipeline`, enforce JS/TS/Go syntax error checks, parse LLM remediation JSON responses, and fix polyglot LSP handling. (completed 2026-10-16)
- [x] **Phase 2: High-Impact Engine Modular Refactoring (P1)** - Introduce `WorldIndex<'a>`, decompose `propagate.rs`, dynamically discover CWEs from `RuleSet`, and optimize SCC summary convergence. (completed 2026-10-16)
- [x] **Phase 3: Maintainability, DRY Consolidation & Sandbox Hardening (P2)** - Unify AST-aware comment suppression parsing, consolidate MITRE mappings, and harden remediation sandboxes and git CLI invocations. (completed 2026-10-16)
- [x] **Phase 4: Polyglot Extensibility & Standalone Packaging (P3)** - Embed default rule packs at compile time and extend cross-file class/DTO resolution across Python, JS/TS, and Go. (completed 2026-10-16)

## Phase Details

### Phase 1: Critical Architectural & Correctness Fixes (P0)

**Goal**: Eliminate duplicated scan pipelines and circular module dependencies while fixing polyglot syntax validation, LLM provider patch parsing, and LSP polyglot correctness.
**Depends on**: Nothing (first phase)
**Requirements**: PIPE-01, SYNT-01, REMD-01, LSP-01
**Success Criteria** (what must be TRUE):

  1. `cli`, `fix`, `remediation`, and `lsp` invoke a unified `ScanPipeline` in `src/engine/`, `src/remediation/` has zero imports from `crate::cli`, and `flowscope fix` honors `# flowscope: ignore` suppressions and finding deduplication.
  2. `parse_javascript` and `parse_golang` return `Err` when `tree.root_node().has_error()` is true, and unit tests verify `remediation::verify::check_syntax` rejects malformed JS, TS, and Go code.
  3. All 4 LLM remediation providers (`openai`, `anthropic`, `gemini`, `ollama`) parse structured JSON responses into `Vec<FilePatchCandidate>` with unit tests covering valid, markdown-fenced, and malformed payloads.
  4. `LspHandler` loads all polyglot rules (`rules/`), emits `// flowscope: ignore` for `.go` files, caps `Content-Length` at 32 MiB, and stores its summary cache in memory rather than `/tmp/summary-cache.json`.

**Plans**: 3/3 plans executed

- [x] 01-01-PLAN.md
- [x] 01-02-PLAN.md
- [x] 01-03-PLAN.md

### Phase 2: High-Impact Engine Modular Refactoring (P1)

**Goal**: Decompose the monolithic taint propagation engine around a cohesive `WorldIndex<'a>` context, remove hardcoded CWE restrictions, and optimize interprocedural summary convergence.
**Depends on**: Phase 1
**Requirements**: MOD-01, MOD-02, PERF-01
**Success Criteria** (what must be TRUE):

  1. The 11 interprocedural index arguments are bundled into `WorldIndex<'a>` / `AnalysisContext<'a>`, and `src/engine/propagate.rs` is decomposed into focused submodules with no single file exceeding 750 LOC.
  2. `IN_SCOPE_CWES` is replaced by dynamic `RuleSet::active_cwes()` discovery in `propagate.rs` and `summary.rs`, verified by a test showing a custom CWE rule (e.g., `CWE-601`) propagating across function boundaries.
  3. `compute_summaries_with_budget` processes call-graph SCCs in bottom-up topological order via `petgraph::algo::tarjan_scc` and uses precomputed `u64` structural hashes instead of `format!("{func:?}")`.

**Plans**: 2/2 plans executed

- [x] 02-01-PLAN.md
- [x] 02-02-PLAN.md

### Phase 3: Maintainability, DRY Consolidation & Sandbox Hardening (P2)

**Goal**: Eliminate duplicated suppression and MITRE mapping logic across frontends/reporters and harden filesystem sandbox and git subprocess boundaries.
**Depends on**: Phase 2
**Requirements**: DRY-01, DRY-02, SNDX-01
**Success Criteria** (what must be TRUE):

  1. Python, JS/TS, and Go share a unified comment suppression extractor in `src/ir/` that ignores `"//"` or `"#"` inside string literals (e.g., URLs like `"https://example.com"`).
  2. `src/report/pr.rs` queries the canonical `rules/mappings/mitre.json` loader in `src/report/mitre.rs` with zero duplicate hardcoded CWE/CAPEC/ATT&CK/ATLAS match arms.
  3. `remediation::verify::write_sandbox` preserves sanitized relative directory paths (preventing collisions between `src/a/handler.py` and `src/b/handler.py`), and `src/git/mod.rs` uses `tempfile::TempDir` and `--` path separators.

**Plans**: 2/2 plans executed

- [x] 03-01-PLAN.md
- [x] 03-02-PLAN.md

### Phase 4: Polyglot Extensibility & Standalone Packaging (P3)

**Goal**: Enable standalone binary execution from any working directory and achieve cross-file class/DTO schema parity across Python, TypeScript, and Go.
**Depends on**: Phase 3
**Requirements**: EXT-01, EXT-02
**Success Criteria** (what must be TRUE):

  1. Default `rules/` YAML packs and `rules/mappings/mitre.json` are embedded at compile time as a fallback when no local `rules/` directory exists, allowing `flowscope scan` to run outside the repository checkout.
  2. `ClassHierarchyIndex`, `ClassIndex`, and `ClassSchemaIndex` resolve across file boundaries via `NamingEnvironment`, and `src/ir/javascript.rs` extracts TypeScript class/interface field schemas (`ClassFieldDefIr`) for automatic DTO entrypoint seeding.
  3. All 5 recall dimensions, >85% precision, 100% SARIF flow fidelity, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and living documentation (`README.md`, `docs/CHANGELOG.md`, `docs/BACKLOG.md`, `docs/CLI_REFERENCE.md`) are verified and synchronized.

**Plans**: 2/2 plans executed

- [x] 04-01-PLAN.md
- [x] 04-02-PLAN.md

## Progress

**Execution Order:**
Phases execute in numeric order: 1 → 2 → 3 → 4

| Phase | Plans Complete | Status | Completed |
|-------|----------------|--------|-----------|
| 1. Critical Architectural & Correctness Fixes (P0) | 3/3 | Complete    | 2026-10-16 |
| 2. High-Impact Engine Modular Refactoring (P1) | 2/2 | Complete    | 2026-10-16 |
| 3. Maintainability, DRY Consolidation & Sandbox Hardening (P2) | 2/2 | Complete    | 2026-10-16 |
| 4. Polyglot Extensibility & Standalone Packaging (P3) | 2/2 | Complete    | 2026-10-16 |

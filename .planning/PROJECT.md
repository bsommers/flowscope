# Flowscope

## What This Is

Flowscope is a fast, deterministic, zero-build interprocedural dataflow and taint analysis engine written in Rust (`v0.4.2`, 26,601 LOC across 54 modules). Operating directly on Tree-sitter concrete syntax trees lowered into a typed Intermediate Representation (`FileIr` / `FunctionIr`), Flowscope traces untrusted data across files, packages, classes, and closures in Python, JavaScript/TypeScript, and Go with sub-25ms full-scan latency, 100% SARIF v2.1.0 `codeFlows` fidelity, air-gapped local execution, an interactive stdio LSP server, and closed-loop verification-gated LLM remediation (`flowscope fix`).

## Core Value

Deliver sub-25ms, zero-build interprocedural taint analysis with 100% SARIF dataflow trace fidelity and >85% precision across Python, JavaScript/TypeScript, and Go while upholding strict modular boundaries and zero-telemetry local execution.

## Requirements

### Validated

- ✓ Polyglot Tree-sitter AST lowering (`FileIr`, `FunctionIr`, `StatementIr`) for Python, JS/TS, and Go — existing (`src/ir/`)
- ✓ Closed 5-category taint state machine (`Source`, `Propagator`, `Sanitizer`, `Sink`, `Invariant`) — existing (`src/rules/`, `src/engine/`)
- ✓ Bottom-up interprocedural summary synthesis, call-graph construction, and cross-file taint propagation — existing (`src/engine/`)
- ✓ Multi-format reporting (SARIF v2.1.0 with `codeFlows`, CycloneDX v1.5 + VEX, HTML, Markdown, GitHub PR reviews, SVG/Mermaid/DOT graphs) — existing (`src/report/`)
- ✓ 5-dimensional recall evaluation harness and benchmark scoring suite (`scan`, `eval`, `bench`, `audit`, `ci`) — existing (`src/eval/`, `src/cli/`)
- ✓ Interactive LSP daemon with live diagnostics and quick-fix code actions — existing (`src/lsp/`)
- ✓ Verification-gated LLM auto-remediation pipeline (`flowscope fix`) — existing (`src/remediation/`)

### Active

- [ ] `PIPE-01`: Extract unified `ScanPipeline` in `src/engine/` to eliminate 4x duplicated scan setup (`cli`, `fix`, `remediation`, `lsp`), apply deduplication and `# flowscope: ignore` suppressions consistently across `fix`/`remediation`, and break the `cli` <-> `remediation` circular dependency.
- [ ] `SYNT-01`: Enforce Tree-sitter `root.has_error()` syntax validation in JS/TS (`src/ir/javascript.rs`) and Go (`src/ir/golang.rs`) parsers so `remediation::verify::check_syntax` rejects syntactically invalid JS/TS/Go LLM patches.
- [ ] `REMD-01`: Implement structured JSON patch response parsing (`Vec<FilePatchCandidate>`) in `src/remediation/provider/mod.rs` for `openai`, `anthropic`, `gemini`, and `ollama` providers.
- [ ] `LSP-01`: Fix `LspHandler` in `src/lsp/handler.rs` to load polyglot rules (`rules/`), use `//` comment prefix for `.go` code actions, cap `Content-Length` allocation in `src/lsp/mod.rs`, and eliminate `/tmp/summary-cache.json` disk contention on every keystroke.
- [ ] `MOD-01`: Bundle the 11-parameter engine context into `WorldIndex<'a>` / `AnalysisContext<'a>` and decompose `src/engine/propagate.rs` (2,438 LOC) into focused submodules.
- [ ] `MOD-02`: Replace hardcoded `IN_SCOPE_CWES` loops in `propagate.rs` and `summary.rs` with dynamic `RuleSet`-driven CWE discovery.
- [ ] `PERF-01`: Use `tarjan_scc` bottom-up topological SCC ordering in `src/engine/summary.rs::compute_summaries_with_budget` and precompute `FunctionIr` structural `u64` hashes once per scan instead of `format!("{func:?}")` string allocations.
- [ ] `DRY-01`: Unify comment suppression extraction across Python, JS/TS, and Go in `src/ir/` using Tree-sitter comment nodes or string-aware scanning to prevent naive `line.find("//")` false matches inside URL literals.
- [ ] `DRY-02`: Consolidate hardcoded MITRE CWE/CAPEC/ATT&CK/ATLAS lookup tables in `src/report/pr.rs` with `rules/mappings/mitre.json`.
- [ ] `SNDX-01`: Preserve sanitized relative directory structure in `remediation::verify::write_sandbox` instead of flattening to `file_name()`, and use `tempfile::TempDir` + `--` argument separators in `src/git/mod.rs`.
- [ ] `EXT-01`: Embed default `rules/` YAML packs and `mitre.json` into the binary as a compile-time fallback for location-independent execution outside the repo checkout.
- [ ] `EXT-02`: Extend `ClassHierarchyIndex`, `ClassIndex`, and `ClassSchemaIndex` across file boundaries via `NamingEnvironment` and add TypeScript class/interface DTO schema extraction in `src/ir/javascript.rs`.

### Out of Scope

- Cloud SaaS backend or telemetry upload — violates Principle IV (Air-Gapped Local Execution)
- Build-dependent AST extraction or external language runtimes — violates Principle II (Zero-Build & Sub-Second Latency)
- Regex-based raw source scanning — violates Principle I (Structural Matching Over Raw Text)

## Context

- Comprehensive codebase mapping completed in `.planning/codebase/` (`STACK.md`, `ARCHITECTURE.md`, `STRUCTURE.md`, `CONVENTIONS.md`, `TESTING.md`, `INTEGRATIONS.md`, `CONCERNS.md`).
- Full graph-based and line-level code architecture review completed in `docs/ARCHITECTURE_REVIEW.md` and `.planning/reviews/ARCHITECTURE_REVIEW_PLAN.md` (Overall Grade: `A- (91/100)`).
- Milestone v0.4.3 targets executing all P0–P3 architectural remediation phases while preserving 0 clippy warnings, 100% test pass rate, >85% precision, and 100% SARIF flow fidelity.

## Constraints

- **Tech Stack**: Rust 2021 (`1.75+`), `tree-sitter` `0.22.x`, `petgraph` `0.6.x`, `rayon` `1.10.x`
- **Performance**: Keystroke LSP latency <15ms; full scan latency <25ms
- **Quality Gates**: `cargo clippy --all-targets -- -D warnings` (0 warnings), `cargo test` (100% pass), no degradation on 5-dimensional recall or >85% precision
- **Documentation Sync**: Mandatory update to living docs (`CHANGELOG.md`, `BACKLOG.md`, `CLI_REFERENCE.md`, `README.md`) per `AGENTS.md`

## Key Decisions

| Decision | Rationale | Outcome |
|----------|-----------|---------|
| Extract `ScanPipeline` into `src/engine/pipeline.rs` | Eliminates 4x duplicated orchestration across CLI, Fix, Remediation, and LSP and removes `cli <-> remediation` cycle | — Pending |
| Introduce `WorldIndex<'a>` in `src/engine/` | Replaces 11-parameter signatures across `propagate.rs` and `summary.rs` and enables clean submodule decomposition | — Pending |
| Dynamic `RuleSet::active_cwes()` discovery | Decouples engine loops from hardcoded 12-CWE array so custom YAML rules with new CWEs propagate interprocedurally | — Pending |
| Topological SCC summary convergence + `u64` IR hashing | Eliminates `O(D * N)` fixed-point iterations and `format!("{func:?}")` heap allocations on every convergence pass | — Pending |

## Evolution

This document evolves at phase transitions and milestone boundaries.

**After each phase transition** (via `/gsd:verify-work` or `/gsd:execute-phase`):
1. Requirements invalidated? → Move to Out of Scope with reason
2. Requirements validated? → Move to Validated with phase reference
3. New requirements emerged? → Add to Active
4. Decisions to log? → Add to Key Decisions
5. "What This Is" still accurate? → Update if drifted

**After each milestone** (via `/gsd:complete-milestone`):
1. Full review of all sections
2. Core Value check — still the right priority?
3. Audit Out of Scope — reasons still valid?
4. Update Context with current state

---
*Last updated: 2026-10-16 after initialization*

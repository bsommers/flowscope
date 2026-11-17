# Flowscope

## What This Is

Flowscope is a fast, deterministic, zero-build interprocedural dataflow and taint analysis engine written in Rust (`v0.4.3`). Operating directly on Tree-sitter concrete syntax trees lowered into a typed Intermediate Representation (`FileIr` / `FunctionIr`), Flowscope traces untrusted data across files, packages, classes, DTO schemas, and closures in Python, JavaScript/TypeScript, and Go with sub-25ms full-scan latency, compile-time embedded rule and MITRE catalogs, 100% SARIF v2.1.0 `codeFlows` fidelity, air-gapped local execution, an interactive stdio LSP server, and closed-loop verification-gated LLM remediation (`flowscope fix`).

## Core Value

Deliver sub-25ms, zero-build interprocedural taint analysis with 100% SARIF dataflow trace fidelity and >85% precision across Python, JavaScript/TypeScript, and Go while upholding strict modular boundaries and zero-telemetry local execution.

## Current Milestone: v0.5.0 Frontend Taint Fidelity, Real-World Ground Truth & Opt-in LLM Triage

**Goal:** Raise real-world vulnerability recall by stopping the Python/JS/TS/Go frontends from silently dropping taint, re-baseline on honest real-CVE ground truth (accepting lower headline numbers), and add an opt-in LLM layer for semantic detectors and false-positive triage.

**Target features:**
- Honest baseline: corrected README/BENCHMARK numbers, relabelled "held-out" data, refreshed roadmap docs
- Frontend taint fidelity (unknown expr/stmt conservatism, `elif`/`while`/`+=`/closures/match/try/await lowering) gated by a 60-probe CI suite
- Real-world repo-level CVE ground truth (vuln/fixed commit pairs) with file+CWE and flow-step matching
- Go/JS/TS rule-pack parity (CWE-020/434/502/918, Go 094)
- Framework-aware source/sink model rework (receiver-typed sinks, fewer corpus-fitted rules, richer sanitizers)
- Opt-in LLM layer (flagged, cached verdicts, local Ollama option) for authorization CWEs and FP triage
- Re-scoped synth corpus expansion (Phases 2-3) and `SYNTH_TOKEN` CI secret
- Java is the next language after these (deferred to a later milestone)

**Source:** `docs/NEXT_MILESTONE_INPUT_PLAN.md`. Owner decisions (2026-11-16): lower headline numbers accepted; opt-in LLM layer accepted.

## Requirements

### Validated

- ✓ Polyglot Tree-sitter AST lowering (`FileIr`, `FunctionIr`, `StatementIr`) for Python, JS/TS, and Go — existing (`src/ir/`)
- ✓ Closed 5-category taint state machine (`Source`, `Propagator`, `Sanitizer`, `Sink`, `Invariant`) — existing (`src/rules/`, `src/engine/`)
- ✓ Bottom-up interprocedural summary synthesis, call-graph construction, and cross-file taint propagation — existing (`src/engine/`)
- ✓ Multi-format reporting (SARIF v2.1.0 with `codeFlows`, CycloneDX v1.5 + VEX, HTML, Markdown, GitHub PR reviews, SVG/Mermaid/DOT graphs) — existing (`src/report/`)
- ✓ 5-dimensional recall evaluation harness and benchmark scoring suite (`scan`, `eval`, `bench`, `audit`, `ci`) — existing (`src/eval/`, `src/cli/`)
- ✓ Interactive LSP daemon with live diagnostics and quick-fix code actions — existing (`src/lsp/`)
- ✓ Verification-gated LLM auto-remediation pipeline (`flowscope fix`) — existing (`src/remediation/`)
- ✓ `PIPE-01`: Unified `ScanPipeline` in `src/engine/pipeline.rs` eliminating 4x duplicated scan setup and removing the `cli <-> remediation` circular dependency — Phase 01
- ✓ `SYNT-01`: Tree-sitter `root.has_error()` syntax validation in JS/TS and Go parsers for `remediation::verify::check_syntax` — Phase 01
- ✓ `REMD-01`: Structured JSON patch response parsing (`Vec<FilePatchCandidate>`) across `openai`, `anthropic`, `gemini`, and `ollama` providers — Phase 01
- ✓ `LSP-01`: Polyglot rule loading, Go `//` quick-fix comments, 16 MiB `Content-Length` cap, and removal of per-keystroke `/tmp/summary-cache.json` writes in `src/lsp/` — Phase 01
- ✓ `MOD-01`: `WorldIndex<'a>` context bundling and decomposition of `src/engine/propagate/` into focused submodules — Phase 02
- ✓ `MOD-02`: Dynamic `RuleSet::active_cwes()` discovery replacing hardcoded `IN_SCOPE_CWES` loops — Phase 02
- ✓ `PERF-01`: Tarjan SCC bottom-up topological ordering in `compute_summaries_with_budget` and precomputed `u64` `FunctionIr` structural hashes — Phase 02
- ✓ `DRY-01`: Unified string-aware comment suppression extraction across Python, JS/TS, and Go in `src/ir/mod.rs` — Phase 03
- ✓ `DRY-02`: Consolidated MITRE CWE/CAPEC/ATT&CK/ATLAS lookup tables in `src/report/pr.rs` onto `rules/mappings/mitre.json` — Phase 03
- ✓ `SNDX-01`: Preserved sanitized relative directory structure in `remediation::verify::write_sandbox` and enforced `tempfile::TempDir` + `--` argument separators in `src/git/mod.rs` — Phase 03
- ✓ `EXT-01`: Compile-time embedded default `rules/` YAML packs and `rules/mappings/mitre.json` in `src/rules/embedded.rs` for standalone execution — Phase 04
- ✓ `EXT-02`: Cross-file `ClassHierarchyIndex`, `ClassIndex`, and `ClassSchemaIndex` resolution via `NamingEnvironment` and TypeScript class/interface/decorator DTO schema extraction in `src/ir/javascript.rs` — Phase 04

### Active

- [ ] v0.5.0 scope — see `.planning/REQUIREMENTS.md` (defined from `docs/NEXT_MILESTONE_INPUT_PLAN.md`).

### Out of Scope

- Cloud SaaS backend or telemetry upload — violates Principle IV (Air-Gapped Local Execution)
- Build-dependent AST extraction or external language runtimes — violates Principle II (Zero-Build & Sub-Second Latency)
- Regex-based raw source scanning — violates Principle I (Structural Matching Over Raw Text)

## Context

- Comprehensive codebase mapping completed in `.planning/codebase/` (`STACK.md`, `ARCHITECTURE.md`, `STRUCTURE.md`, `CONVENTIONS.md`, `TESTING.md`, `INTEGRATIONS.md`, `CONCERNS.md`).
- Full graph-based and line-level code architecture review completed in `docs/ARCHITECTURE_REVIEW.md` and `.planning/reviews/ARCHITECTURE_REVIEW_PLAN.md` (Overall Grade: `A- (91/100)`).
- Milestone v0.4.3 completed all P0–P3 architectural remediation phases (Phases 01–04) with 0 clippy warnings, 100% test pass rate, >85% precision, and 100% SARIF flow fidelity.

## Constraints

- **Tech Stack**: Rust 2021 (`1.75+`), `tree-sitter` `0.22.x`, `petgraph` `0.6.x`, `rayon` `1.10.x`
- **Performance**: Keystroke LSP latency <15ms; full scan latency <25ms
- **Quality Gates**: `cargo clippy --all-targets -- -D warnings` (0 warnings), `cargo test` (100% pass), no degradation on 5-dimensional recall or >85% precision
- **Documentation Sync**: Mandatory update to living docs (`CHANGELOG.md`, `BACKLOG.md`, `CLI_REFERENCE.md`, `README.md`) per `AGENTS.md`

## Key Decisions

| Decision | Rationale | Outcome |
|----------|-----------|---------|
| Extract `ScanPipeline` into `src/engine/pipeline.rs` | Eliminates 4x duplicated orchestration across CLI, Fix, Remediation, and LSP and removes `cli <-> remediation` cycle | ✓ Validated (Phase 01) |
| Introduce `WorldIndex<'a>` in `src/engine/` | Replaces 11-parameter signatures across `propagate.rs` and `summary.rs` and enables clean submodule decomposition | ✓ Validated (Phase 02) |
| Dynamic `RuleSet::active_cwes()` discovery | Decouples engine loops from hardcoded 12-CWE array so custom YAML rules with new CWEs propagate interprocedurally | ✓ Validated (Phase 02) |
| Topological SCC summary convergence + `u64` IR hashing | Eliminates `O(D * N)` fixed-point iterations and `format!("{func:?}")` heap allocations on every convergence pass | ✓ Validated (Phase 02) |
| Embed default `rules/` and `mitre.json` via `include_str!` | Enables standalone binary execution outside repo checkouts while preserving filesystem overrides | ✓ Validated (Phase 04) |
| Cross-file OO & TypeScript DTO resolution via `NamingEnvironment` | Extends `ClassHierarchyIndex`, `ClassIndex`, and `ClassSchemaIndex` across file imports and adds TS interface/class/decorator DTO extraction | ✓ Validated (Phase 04) |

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
*Last updated: 2026-11-16 after starting milestone v0.5.0*

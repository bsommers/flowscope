---
gsd_state_version: "1.0"
milestone: v0.5.0
milestone_name: Frontend Taint Fidelity, Real-World Ground Truth & Opt-in LLM Triage
status: planning
last_updated: "2026-11-17T04:13:01.079Z"
last_activity: 2026-11-16
progress:
  total_phases: 0
  completed_phases: 0
  total_plans: 0
  completed_plans: 0
  percent: 0
---

# Project State

## Project Reference

See: [.planning/PROJECT.md](PROJECT.md) and [.planning/CHECKPOINT.md](CHECKPOINT.md)

**Core value:** Deliver sub-25ms, zero-build interprocedural taint analysis with 100% SARIF dataflow trace fidelity and >85% precision across Python, JavaScript/TypeScript, and Go while upholding strict modular boundaries and zero-telemetry local execution.
**Current focus:** Release `v0.4.6` complete — all backlog items (`#12`, `#13`, `#15`) shipped.

## Current Position

Phase: Not started (defining requirements)
Plan: —
Status: Defining requirements
Last activity: 2026-11-16 — Milestone v0.5.0 started

## Accumulated Context

### Decisions

- **v0.4.3 Architecture Remediation (Phases 01–04)**:
  - Unified `ScanPipeline` in `src/engine/pipeline.rs` across CLI, Fix, Remediation, and LSP (`PIPE-01`).
  - Introduced `WorldIndex<'a>` (`AnalysisContext<'a>`) and decomposed `src/engine/propagate/` into 7 focused submodules, each `<= 750` LOC (`MOD-01`).
  - Added dynamic `RuleSet::active_cwes()` discovery (`MOD-02`) and bottom-up Tarjan SCC summary convergence with `u64` structural IR hashes (`PERF-01`).
  - Unified CST comment suppression extraction (`DRY-01`), canonicalized MITRE mappings in `src/report/mitre.rs` (`DRY-02`), and hardened verification sandboxes and `git` subprocess argument separators (`SNDX-01`).
  - Embedded all default YAML rule packs and `rules/mappings/mitre.json` into the binary (`EXT-01`) and extended class hierarchy, receiver method, and TypeScript DTO schema resolution across file boundaries (`EXT-02`).
- **v0.4.4 Post-Release Code Review & Coverage Audit Remediation**:
  - Resolved all 15 findings in `.planning/reviews/CLAUDE_CODE_REVIEW_v0.4.3.md` plus 4 unused `WorldIndex` fields (`6fcbc2c`, `520eed3`).
  - Established `cargo-llvm-cov` coverage baseline (`88.74%` lines, `85.48%` functions) in `docs/TEST_COVERAGE.md` (`d6647e0`).
  - Fixed multi-patch line-drift, stale-line guard, and CRLF preservation in `flowscope fix --apply` (`dc9cbc3`).
  - Merged PR `#14` (Matthews Correlation Coefficient in `eval/`) and PR `#16` (self-contained tracked benchmark corpus fixtures under `tests/fixtures/corpus/`) into `v0.4.4` (`04da9cc`, `3df0d75`, `89b5753`).
  - Installed `flowscope 0.4.4` release binary to `~/.cargo/bin/flowscope`, `~/.local/bin/flowscope`, and `/usr/local/bin/flowscope`.

### Pending Todos (from `docs/BACKLOG.md`)

- [x] **Issue #15**: Power Analysis and Statistical Stability Subcommands (`flowscope-eval power`).
- [x] **Issue #13**: CI Corpus Syntax Validation Gate across Polyglot Fixtures.
- [x] **Issue #12**: Expand Held-Out Benchmark Slices for Low-Sample Strata ($n \ge 15$).

### Blockers/Concerns

None.

## Session Continuity

Last session: 2026-11-02
Stopped at: Release `v0.4.6` prepared and tagged
Resume file: `.planning/CHECKPOINT.md`

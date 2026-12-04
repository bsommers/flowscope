---
gsd_state_version: "1.0"
milestone: v0.5.0
milestone_name: Frontend Taint Fidelity, Real-World Ground Truth & Opt-in LLM Triage
current_phase: 12
current_phase_name: LLM Semantic Detectors & FP Triage
status: milestone_complete_pending_commit
stopped_at: Phase 12 landed and measured against local Ollama; ready for commit authorization
last_updated: "2026-12-04T18:25:00Z"
last_activity: 2026-12-04
last_activity_desc: Verified Phases 11-12 gates and refreshed session checkpoint
state_head: 55fde01
progress:
  total_phases: 8
  completed_phases: 6
  total_plans: 12
  completed_plans: 12
---

# Project State

## Project Reference

See: [.planning/PROJECT.md](PROJECT.md) (updated 2026-11-16) and [.planning/CHECKPOINT.md](CHECKPOINT.md)

**Core value:** Deliver sub-25ms, zero-build interprocedural taint analysis with 100% SARIF dataflow trace fidelity and >85% precision across Python, JavaScript/TypeScript, and Go while upholding strict modular boundaries and zero-telemetry local execution.
**Current focus:** Milestone `v0.5.0` implementation complete (`v0.4.4–v0.4.6` shipped as point releases; `v0.5.0` in progress pending commit/caveat review). Phases 5, 8, 9, 10, 11, and 12 complete; Phases 6 & 7 landed with documented caveats. Phase 10 is pinned at `bsommers/synth@3e4e66f`.

## Current Position

Phase: 12 of 12 (LLM Semantic Detectors & FP Triage) — Phases 5, 8, 9, 10, 11, and 12 complete; Phases 6 & 7 landed with caveats
Plan: 1/1 (complete; uncommitted)
Status: Phase 12 complete; awaiting user commit authorization
Last activity: 2026-12-03 — Phase 12 semantic auth detectors and annotate-only FP triage landed and measured

Progress: [████████] 100% (8 of 8 v0.5.0 phases landed; 6 complete, 2 with caveats)

## Milestone v0.5.0 Phase Map

| Phase | Name | Requirements | Notes |
|-------|------|--------------|-------|
| 5 | Honest Baseline, Probe Gate & CI Ops | BASE-01..04, FRONT-01, OPS-01 | First; unblocks everything |
| 6 | Frontend Taint Fidelity | FRONT-02..06 | Parallel with Phase 7 |
| 7 | Real-World CVE Ground Truth | TRUTH-01..05 | Parallel with Phase 6 |
| 8 | Go/JS/TS Rule-Pack Parity | RULE-01..03 | After Phase 5 gate; sequenced after 6 and 7 |
| 9 | Framework-Aware Source/Sink Model | MODEL-01..05 | After 6, 7, 8 |
| 10 | Synth Corpus Expansion (Re-scoped) | SYNTH-01, SYNTH-02 | After 6, 7, 9 |
| 11 | Opt-in LLM Substrate & Spec Mining | LLM-01, 02, 03, 06, MODEL-06 | After 9 (and 10) |
| 12 | LLM Semantic Detectors & FP Triage | LLM-04, LLM-05 | Last; needs 7 and 11 |

## Performance Metrics

**Velocity:**
- Total plans completed: 0 (v0.5.0)
- Average duration: —
- Total execution time: —

## Accumulated Context

### Decisions

- **Owner decisions (2026-11-16)**: lower headline numbers after re-baselining are accepted; an opt-in LLM layer is accepted (flag-gated, cached verdicts, local Ollama option, no default telemetry). Java is the next language after this milestone (deferred, `LANG-01`).
- **Roadmap v0.5.0 (2026-11-16)**:
  - Phase numbering continues from v0.4.3 (Phases 1–4). v0.4.4–v0.4.6 shipped as point releases without numbered phases, so v0.5.0 starts at Phase 5.
  - `FRONT-01` (probe CI gate) and `OPS-01` (`SYNTH_TOKEN`) are folded into Phase 5 so the gate exists before any frontend or rule work and CI is unblocked early.
  - `MODEL-06` (LLM-assisted spec mining) is mapped to Phase 11 rather than Phase 9 because it depends on the opt-in LLM substrate (`LLM-01`, `LLM-03`).
  - Synth expansion (Phase 10) follows the model rework (Phase 9) so new fixtures use real framework sources instead of bare-parameter sources.
  - Probe baseline (25/60: Python 9/24, JS 7/20, Go 9/16) and synth rescoring figures are agent-reported; Phase 5 reproduces them and the reproduced numbers become the gate baseline.
- **v0.4.3 Architecture Remediation (Phases 01–04)**:
  - Unified `ScanPipeline` in `src/engine/pipeline.rs` across CLI, Fix, Remediation, and LSP (`PIPE-01`).
  - Introduced `WorldIndex<'a>` (`AnalysisContext<'a>`) and decomposed `src/engine/propagate/` into 7 focused submodules, each `<= 750` LOC (`MOD-01`).
  - Added dynamic `RuleSet::active_cwes()` discovery (`MOD-02`) and bottom-up Tarjan SCC summary convergence with `u64` structural IR hashes (`PERF-01`).
  - Unified CST comment suppression extraction (`DRY-01`), canonicalized MITRE mappings in `src/report/mitre.rs` (`DRY-02`), and hardened verification sandboxes and `git` subprocess argument separators (`SNDX-01`).
  - Embedded all default YAML rule packs and `rules/mappings/mitre.json` into the binary (`EXT-01`) and extended class hierarchy, receiver method, and TypeScript DTO schema resolution across file boundaries (`EXT-02`).
- **v0.4.4–v0.4.6 (shipped point releases, 2026-10-22 to 2026-11-02)**:
  - v0.4.4: resolved all 15 findings in `.planning/reviews/CLAUDE_CODE_REVIEW_v0.4.3.md` plus 4 unused `WorldIndex` fields; `cargo-llvm-cov` baseline (`88.74%` lines, `85.48%` functions); fixed `flowscope fix --apply` line-drift, stale-line guard, and CRLF handling; merged PR `#14` (MCC) and PR `#16` (self-contained corpus fixtures).
  - v0.4.5: cross-platform installers and multi-target binary distribution.
  - v0.4.6: backlog `#12`, `#13`, `#15` shipped (held-out slices n >= 39, CI corpus syntax gate, `flowscope-eval power`), plus MCC reporting and synth Phase 1 power expansion.

### Pending Todos

- [x] Phase 5 (`BASE-04`): reconcile uncommitted `.planning/CHECKPOINT.md` edits and refresh `docs/BACKLOG.md` against the v0.4.4–v0.4.6 history and v0.5.0 scope.
- [x] Phase 5 (`OPS-01`): `SYNTH_TOKEN` is present by name on both repos and `bench.yml` is green on both (`8b94d8a`).
- Deferred past v0.5.0: Java frontend (`LANG-01`), PHP/C# (`LANG-02`), path-sensitive predicate narrowing (`ADV-01`), incremental watcher daemon (`ADV-02`).

### Blockers/Concerns

- Source-plan findings (probe counts, rescoring, code locations such as `src/ir/parser.rs:903-936`, `src/engine/propagate/expr.rs:344`, `stmt.rs:223`, `sinks.rs:479`) are agent-reported and unverified until `BASE-03` reproduces them.
- Frontend fidelity work (Phase 6) risks false-positive and latency increases; the sub-25ms budget and probe gate are the guardrails.
- Model rework (Phase 9) landed. Synth recall dipped where a private helper's own parameter had been the only source and the caller expression (`int(request["query"]["size"])`, `base64.StdEncoding.DecodeString`) does not propagate. The real-CVE set (Phase 7) stays a 6-file feasibility sample, not a headline.
- Real-CVE dataset licensing and repo-level availability (CVEfixes, OSSF CVE benchmark, PatchEval) must be confirmed in Phase 7.
- `05-08` (2026-12-02): closed. `bench.yml` is green on both repos at `8b94d8a`. See `.planning/phases/05-honest-baseline-probe-gate-ci-ops/05-OPS-EVIDENCE.md`.

## Session Continuity

Last session: 2026-12-04T18:25:00Z
Stopped at: Phases 11 and 12 landed and verified (uncommitted on master at 55fde01); checkpoint refreshed
Resume file: docs/HANDOFF.md

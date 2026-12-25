---
gsd_state_version: "1.0"
milestone: v0.6.0
milestone_name: Language Expansion (LANG-01 Java Frontend)
current_phase: 13
current_phase_name: Java Frontend & Spring/Servlet Rules (LANG-01)
status: v0.5.0_released_lang01_next
stopped_at: v0.5.0 tagged and its GitHub release (18 assets) published on both repos; Phase 13 (LANG-01 Java) has no context or plan yet
last_updated: "2026-12-25T22:48:00Z"
last_activity: 2026-12-25
last_activity_desc: Cut the v0.5.0 release (version bump, release notes, tag)
state_head: f294cef
progress:
  total_phases: 8
  completed_phases: 8
  total_plans: 12
  completed_plans: 12
---

# Project State

## Project Reference

See: [.planning/PROJECT.md](PROJECT.md) (updated 2026-11-16) and [.planning/CHECKPOINT.md](CHECKPOINT.md)

**Core value:** Deliver sub-25ms, zero-build interprocedural taint analysis with 100% SARIF dataflow trace fidelity and >85% precision across Python, JavaScript/TypeScript, and Go while upholding strict modular boundaries and zero-telemetry local execution.
**Current focus:** `v0.4.4–v0.4.6` shipped; `v0.5.0` (*Frontend Taint Fidelity, Real-World Ground Truth & Opt-in LLM Triage*) shipped (`2026-12-25`); `v0.6.0` is in progress beginning with `LANG-01` (Java frontend).

## Current Position

Milestone `v0.5.0`: 8/8 phases complete (Phases 5–12 all complete). Phase 10 pinned and rescored at `bsommers/synth@3e4e66f`.
Next Milestone `v0.6.0`: `LANG-01` (Java frontend) is Phase 13. It has no phase directory, context, or plan yet; start with `/gsd-discuss-phase 13`.

Progress: [████████] 100% (8 of 8 v0.5.0 phases complete)

## Accumulated Context

### Decisions

- **Owner decisions (2026-11-16 / 2026-12-04)**: lower headline numbers after re-baselining are accepted; an opt-in LLM layer is accepted (flag-gated, cached verdicts, local Ollama option, no default telemetry); pre-`v0.5.0` caveats closed, `v0.5.0` cut, and `LANG-01` (Java) begins next.
- **Owner decision (2026-12-25)**: finish the `v0.5.0` release (commit the release prep, push `master` to both remotes, tag `v0.5.0`). The release date in the changelog and planning docs is the tag date, `2026-12-25`.
- **v0.5.0 Summary**:
  - Phase 5: Honest baseline scripts, `check-claims`, 60-probe CI gate, `SYNTH_TOKEN` + green `bench.yml`.
  - Phase 6: Frontend constructs + `60/60` probe gate + pre-release `RuleIndex` / `active_taint_cwes` / `rayon` optimization (`7.47 ms` interproc, `17.63 ms` 60-probe `<25 ms`; `54.5–200.1 ms` on 242–331-file `synth@3e4e66f`).
  - Phase 7: Shared `--score-flow-aware` matcher + `24` pinned real-CVE entries (`6` per language, `sample_size_too_small_for_headline: false`).
  - Phase 8: Go/JS/TS rule-pack parity (`CWE-020/434/502/918` + Go `CWE-094`) + parity matrix test.
  - Phase 9: Framework-aware `--source-mode framework` default + receiver-typed sinks + explicit visibility.
  - Phase 10: `bsommers/synth@3e4e66f` expanded and rescored with `v0.5.0` (`TP/FP/FN/TN 181/54/314/390`, P=`0.7702`, R=`0.3657`, MCC=`+0.2813`).
  - Phase 11–12: Opt-in local-first `flowscope llm` (`verdict`, `mine`, `detect`, annotate-only `triage`).

## Session Continuity

Last session: 2026-12-25T22:48:00Z
Stopped at: v0.5.0 tagged and its GitHub release published on both repos; next is Phase 13 (LANG-01 Java) discussion and planning
Resume file: docs/HANDOFF.md

# Phase 5: Honest Baseline, Probe Gate & CI Ops - Discussion Log

> **Audit trail only.** Do not use as input to planning, research, or execution agents.
> Decisions are captured in CONTEXT.md — this log preserves the alternatives considered.

**Date:** 2026-11-17
**Phase:** 5-Honest Baseline, Probe Gate & CI Ops
**Areas discussed:** Probe suite home & gate, Baseline divergence policy, Number generation pipeline, Claim fix & CI/doc sync

---

## Probe suite home & gate
Home: flowscope tests/fixtures/probes ✓ (vs synth, both). Runner: cargo integration test + new CI job ✓ (vs script in bench.yml, eval subcommand). Baseline: committed JSON/TOML ratchet ✓ (vs hardcoded). Detected rule: CWE-78 finding in probe file with source→sink codeFlow ✓ (vs any finding, exact line).

## Baseline divergence policy
Probe origin: author fresh ✓ (vs recover from transcripts). Divergence: reproduced counts become gate, record divergence ✓ (vs fail until explained). Tolerance: none ✓ (vs -1). Improvements: pass with stale warning and --update-baseline ✓ (vs fail on any change).

## Number generation pipeline
Generation: JSON summary + marker-block renderer ✓ (vs paste, shields endpoint). Badge: synth precision incl. negative controls ✓ (vs 3 badges, remove). Drift guard: CI `--check` ✓ (vs manual). Language: eval/ Python ✓ (vs bash).

## Claim fix & CI/doc sync
Datasets: relabel as synthetic smoke ✓ (vs rename, delete). Scrub: qualify current, dated notes on history ✓ (vs rewrite history). SYNTH_TOKEN: set via gh on both repos + green run ✓ (vs document only). Doc sync: ROADMAP/STATE canonical + check ✓ (vs manual).

## Claude's Discretion
Naming, baseline file format, subcommand names, marker syntax, CI job name.

## Deferred Ideas
Extra recall/MCC badges; mirroring probes into synth.

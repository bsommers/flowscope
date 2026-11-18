# Phase 5: Honest Baseline, Probe Gate & CI Ops - Context

**Gathered:** 2026-11-17
**Status:** Ready for planning

<domain>
## Phase Boundary

Every published precision/recall number is re-derivable from committed scripts; the 60 handler probes run as a CI gate protecting later frontend work; planning/docs artifacts tell the truth about v0.4.4–v0.4.6 and v0.5.0; `SYNTH_TOKEN` works in `bench.yml` on both GitHub repos. Requirements: BASE-01..04, FRONT-01, OPS-01. No frontend fixes (Phase 6) and no real-CVE data (Phase 7) here.

</domain>

<decisions>
## Implementation Decisions

### Probe suite & CI gate (FRONT-01)
- **D-01:** The 60 probes live in `tests/fixtures/probes/` in flowscope (self-contained: no `SYNTH_TOKEN`, runs on forks). Layout per language (python 24, javascript 20, go 16), one construct per probe, source (Flask / Express / net-http) → command sink (CWE-078).
- **D-02:** The probes are not in the repo and are authored fresh from the FRONT-02..05 construct list and the documented per-language counts; the reproduced detection counts are the truth.
- **D-03:** Gate = a Rust integration test under `tests/` that scans the probes and compares against a committed baseline file, plus a new, separately named CI job so failures are clearly attributed. It also runs under plain `cargo test`.
- **D-04:** Baseline lives in a committed JSON/TOML file (e.g. `tests/fixtures/probes/baseline.json`) with per-language detected counts. Ratchet-only: Phase 6 raises it by editing the file in the same PR.
- **D-05:** A probe is "detected" iff the scan reports a finding with the expected CWE (78) in the probe's file AND its `codeFlows` trace goes from source to sink. Findings without a flow, or unrelated findings, don't count.
- **D-06:** Zero tolerance: any drop in any language fails the gate. Detecting more than baseline passes with a "baseline is stale" warning; the script offers `--update-baseline`, so ratcheting is a deliberate human commit.

### Baseline divergence (BASE-03)
- **D-07:** If reproduced counts differ from the agent-reported 25/60 (Py 9/24, JS 7/20, Go 9/16), the reproduced counts become the gate baseline, and the divergence (reported vs reproduced, probable cause) is recorded in a phase doc. Phase is not blocked on explaining the gap.
- **D-08:** Per-language synth P/R rescoring is also committed as a script so it's re-derivable from a fresh clone.

### Number generation pipeline (BASE-01)
- **D-09:** Implemented in `eval/` Python (`flowscope-eval` subcommands, pytest-covered) — not bash. A script emits a JSON summary of current eval output (including negative controls); a renderer fills marked blocks (e.g. `<!-- bench:begin/end -->`) in `README.md` and `docs/BENCHMARK_REPORT.md`. No hand-written figures.
- **D-10:** The README badge shows precision on the synth corpus including negative controls, labelled "synth". Additional recall/MCC badges are not added now.
- **D-11:** Drift guard: the render script has a `--check` mode run in CI that regenerates and fails on diff, so stale numbers fail the build.

### Claim correction (BASE-02)
- **D-12:** `eval/data/sample_primevul.jsonl` and `sample_diversevul.jsonl` are kept (files, names, power tests) but relabelled as synthetic smoke data via a marker/README/metadata; real data arrives in Phase 7.
- **D-13:** Current docs (README, `.planning/CHECKPOINT.md`, `docs/`) are qualified: no unqualified "held-out" or "100% precision-recall"; the "SARIF Flow Fidelity 100%" badge is qualified as synth-corpus. Historical `docs/BACKLOG.md` / `CHANGELOG.md` entries keep their text but get a dated correction note.

### CI ops & doc sync (OPS-01, BASE-04)
- **D-14:** `SYNTH_TOKEN` is set on both `bsommers/flowscope` and `nonontic/flowscope` via `gh secret set` and a `bench.yml` run is confirmed green. Requires the user to supply a read-only token for `bsommers/synth`; do NOT set secrets without explicit confirmation. Fork PRs (no secret) skip the synth steps with a clear notice rather than a hard error.
- **D-15:** `ROADMAP.md` + `STATE.md` are canonical; `.planning/CHECKPOINT.md` and `docs/BACKLOG.md` are updated to match, plus a small check (script/test) asserting the shipped-version list (v0.4.4–v0.4.6) and in-progress milestone agree across the four files.

### Claude's Discretion
- Exact probe file naming, baseline file format (JSON vs TOML), subcommand names, marker syntax, and the new CI job's name/placement.

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Milestone & requirements
- `.planning/ROADMAP.md` §Phase 5 — goal and five success criteria
- `.planning/REQUIREMENTS.md` — BASE-01..04, FRONT-01, OPS-01 definitions
- `.planning/STATE.md` — current position and owner decisions (lower headline numbers accepted)
- `docs/NEXT_MILESTONE_INPUT_PLAN.md` — source of the agent-reported 25/60 probe baseline and rescoring claims (to be reproduced, not trusted)

### Code & CI
- `.github/workflows/bench.yml` — existing SYNTH_TOKEN check (lines ~47-60) and benchmark job
- `scripts/run_benchmark.sh` — current benchmark/MCC jq summary
- `eval/power.py`, `eval/metrics.py`, `eval/report.py` — metric/report code to extend
- `src/report/compare.rs` — scoring logic (shared matching rule is Phase 7)

### Docs to correct
- `README.md` (badges incl. Flow Fidelity at line ~24; precision badge), `docs/BENCHMARK_REPORT.md`, `docs/BACKLOG.md` (Issue #12 entry ~line 271), `.planning/CHECKPOINT.md`

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- `eval/` Python package: harness, metrics (MCC), power, report, with `eval/tests` (81 tests) — host the new subcommands.
- `scripts/run_benchmark.sh`: already computes per-CWE and overall metrics via jq.
- `scripts/check_version_sync.sh`: pattern for a consistency check across files (model for BASE-04 check).
- `tests/integration/`, `tests/fixtures/`: where the Rust probe gate and fixtures fit.

### Established Patterns
- Deterministic SARIF output with `codeFlows` — probe detection can parse it.
- Synth corpus is a private repo cloned in CI via `SYNTH_TOKEN`.

### Integration Points
- New CI job beside `bench.yml`; README/report marker blocks; `eval/` CLI entry point.

</code_context>

<specifics>
## Specific Ideas

- Probe constructs per FRONT-03..05: Python `elif`, `while`, `+=`, `str.join`, `list.append`, lambda/closure, `match`; JS `try/catch`, `await`, `for…of`, ternary, callbacks, `switch`; Go `switch`/`select`, `func` literals, `range`, compound assignment.
- Expected-low outcome is acceptable: lower numbers after re-baselining are an accepted result.

</specifics>

<deferred>
## Deferred Ideas

- Extra recall/MCC badges — revisit after Phase 7 real-CVE numbers exist.
- Mirroring probes into synth — only if synth power gating needs them.

</deferred>

---

*Phase: 5-Honest Baseline, Probe Gate & CI Ops*
*Context gathered: 2026-11-17*

# Session Checkpoint & Handoff State

**Date:** 2026-11-28  
**Branch:** `master` at `dc47346` locally; `upstream/master` and `origin/master` at `86dd9e1` (8 newer local v0.5.0 planning commits are unpushed).  
**Status:** Phase 5 plans `05-01` through `05-07` complete and verified; only `05-08` (manual `SYNTH_TOKEN` ops gate) remains before Phase 5 completion.

---

## Current state (2026-11-19)

- **Maintained copy:** [`.planning/CHECKPOINT.md`](../.planning/CHECKPOINT.md) is the maintained copy; [`.planning/ROADMAP.md`](../.planning/ROADMAP.md) and [`.planning/STATE.md`](../.planning/STATE.md) are canonical.
- **Shipped baseline:** `v0.4.4–v0.4.6` shipped as point releases (2026-10-22 to 2026-11-02).
- **Active milestone:** `v0.5.0` (*Frontend Taint Fidelity, Real-World Ground Truth & Opt-in LLM Triage*) is in progress, currently **Phase 5** (Honest Baseline, Probe Gate & CI Ops).

---

## 1. Goal & User Decisions (Verbatim)

1. `/code-review xhigh` on the v0.4.6 release commit, then: **"yes fix 2-8"**
2. Commit, and look at the CWE-434 test: **"yes"**
3. **"push to both remotes; tell me how to setup SYNTH_TOKEN; then upload release"**
4. **"checkpoint"**

Authorizations above were single-use (commit, push, release upload). Re-confirm before any further commit, push, or release action.

---

## 2. Done & Verified

- `db83638` (pushed to both remotes): installer fallbacks now `v0.4.6` with a warning; `tests/fixtures/SYNTH_COMMIT` = `9e90d89`; `bench.yml` clones synth at the pin using secret `SYNTH_TOKEN`; new `scripts/check_version_sync.sh` + `version-sync` gate in `release.yml`; SVG labels updated; Wilson ±0.044 claim clarified (it was correct: every stratum is 40/40).
- `86dd9e1` (pushed to both remotes): CWE-434 treats `os.path.join(dir, name)` like `dir + "/" + name` (untainted final component is not flagged). Corpus-wide CWE-434 findings 8 -> 7 (only the synth `negative_1.py` false positive removed); synthetic-smoke DiverseVul/PrimeVul sample datasets unchanged at 1.000 P/R (template-generated smoke data, no real-world evidential weight; real-CVE data arrives in `v0.5.0` Phase 7); `cargo test` 602/602; clippy clean.
- v0.4.6 GitHub release: 18 assets uploaded to both `bsommers/flowscope` and `nonontic/flowscope` on 2026-11-08, built from tag `v0.4.6` in a temporary worktree via `scripts/package_release.sh --all-targets`. Checksums verified; x86_64 Linux gnu/musl binaries run and print `flowscope 0.4.6`; `scripts/install.sh` installs end to end. arm64, macOS, and Windows binaries were type-checked only (not executed).

## 3. Working-Tree State

- **Phase 5 completed plans (uncommitted on `master`):**
  - `05-01` & `05-02`: `tests/contract/probe_gate.rs` (7 tests passing), `tests/fixtures/probes/` (60 probes: Python 5/24, JS 5/20, Go 6/16; `baseline.json` frozen), `eval/probes.py`, `eval/tests/test_probes.py`.
  - `05-03`: `eval/bench_summary.py`, `eval/bench_render.py`, `eval/results/bench-summary.json` (4 languages, pooled precision 60.9%), generated blocks in `README.md` & `docs/BENCHMARK_REPORT.md`.
  - `05-04` & `05-05`: `eval/claims.py`, `eval/data/SYNTHETIC_SMOKE_DATA.json`, `scripts/check_planning_sync.sh`, corrected current/historical docs (`check-claims` 0 violations, `check_planning_sync.sh` passing, `check_version_sync.sh` passing, `pytest eval/tests` 105 passed).
  - `05-06`: `scripts/reproduce_baseline.sh` (verified with `--skip-synth` and full synth), `.planning/phases/05-honest-baseline-probe-gate-ci-ops/05-BASELINE-DIVERGENCE.md`.
  - `05-07`: `.github/workflows/probe-gate.yml` (`probe-gate` + `docs-honesty`), `.github/workflows/bench.yml` (`workflow_dispatch`, fork-safe `SYNTH_TOKEN` skip with `have_synth`, `bench-summary --check`), `eval/tests/test_ci_workflows.py` (6/6 passed), `docs/CHANGELOG.md` `[Unreleased]`, `.planning/phases/05-honest-baseline-probe-gate-ci-ops/05-07-SUMMARY.md`; `pytest eval/tests` 111/111 passed, `cargo test --test probe_gate` 7/7 passed, `bench-render --check` / `check-claims` / `check_planning_sync.sh` passing.
- **No background processes.** All subagents idle/completed. Run `git status --short` before staging.

## 4. Dead Ends & Facts Worth Keeping

- Anonymous `curl` to release URLs 404s because `bsommers/flowscope` and `nonontic/flowscope` are private; that is not a sandbox issue. Installs need `gh` auth or `GH_TOKEN`.
- `release.yml` has not run since v0.4.2 (that run failed after waiting 24h for a runner). Releases since then are uploaded by hand, so the `version-sync` gate only runs if the workflow is used.
- The x86_64 gnu binary needs glibc >= 2.39 (same as v0.4.5); musl builds cover older systems.
- CWE-022 skips write-mode `open`, so a tainted directory on a file write is not reported by any rule (pre-existing gap, documented in `rules/python/cwe-434.yaml`).
- The "923/923" corpus figure in v0.4.6 notes doesn't match today's gate (1069 synth / 1292 total); origin of 923 unknown, left as is.

## 5. Open Items & Next Command

- **Next Plan (`05-08`, Manual Gate):** Review/commit Phase 5 changes (`05-01`–`05-07`) after explicit user authorization, configure `SYNTH_TOKEN` (fine-grained, `bsommers/synth`, Contents read-only) on both `bsommers/flowscope` and `nonontic/flowscope` via `gh secret set SYNTH_TOKEN`, push `master` to both remotes, and verify `bench.yml` and `probe-gate.yml` pass on both repos (execute `.planning/phases/05-honest-baseline-probe-gate-ci-ops/05-08-PLAN.md`).
- Former Synth Corpus Expansion Phases 2–3 remain re-scoped into `v0.5.0` Phase 10.

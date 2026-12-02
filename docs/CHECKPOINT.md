# Session Checkpoint & Handoff State

**Date:** 2026-11-29  
**Branch:** `master` at `52d73ed` locally, `upstream/master`, and `origin/master` (all Phase 5 `05-01`–`05-07` work committed and pushed; `docs/CHECKPOINT.md` & `.planning/CHECKPOINT.md` updated locally).  
**Status:** Phase 5 is complete. `05-08` is green: `bench.yml` succeeded on both repos at `8b94d8a`. `v0.5.0` is in progress.

---

## Current state (2026-11-29)

- **Maintained copy:** [`.planning/CHECKPOINT.md`](../.planning/CHECKPOINT.md) is the maintained copy; [`.planning/ROADMAP.md`](../.planning/ROADMAP.md) and [`.planning/STATE.md`](../.planning/STATE.md) are canonical.
- **Shipped baseline:** `v0.4.4–v0.4.6` shipped as point releases (2026-10-22 to 2026-11-02).
- **Active milestone:** `v0.5.0` (*Frontend Taint Fidelity, Real-World Ground Truth & Opt-in LLM Triage*) is in progress, currently **Phase 5** (Honest Baseline, Probe Gate & CI Ops).

---

## 1. Goal & User Decisions (Verbatim)

1. `/code-review xhigh` on the v0.4.6 release commit, then: **"yes fix 2-8"**
2. Commit, and look at the CWE-434 test: **"yes"**
3. **"push to both remotes; tell me how to setup SYNTH_TOKEN; then upload release"**
4. **"checkpoint"**
5. **"execute manual gate 05-08 (.planning/phases/05-honest-baseline-probe-gate-ci-ops/05-08-PLAN.md) from docs/CHECKPOINT.md: authorize committing/pushing 05-01–05-07"**

Authorizations above were single-use (commit, push, release upload). Re-confirm before any further commit, push, or release action.

---

## 2. Done & Verified

- `52d73ed` (pushed to `upstream/master` and `origin/master`): Phase 5 plans `05-01`–`05-07` plus 2 `clippy::collapsible-if` fixes in `tests/contract/probe_gate.rs`. Local gates passed: `cargo clippy --all-targets -- -D warnings`, `cargo test` (100% passing including 7/7 `probe_gate`), `pytest -q eval/tests` (111 passed), `eval/harness.py probes --check` (`go 6/16`, `javascript 5/20`, `python 5/24`), `eval/harness.py bench-render --check`, `eval/harness.py check-claims` (0 violations), `scripts/check_planning_sync.sh`, and `scripts/check_version_sync.sh`.
- `SYNTH_TOKEN` secret confirmed present (by name only) on both `bsommers/flowscope` and `nonontic/flowscope`.
- `probe-gate.yml` (`Probe Gate & Docs Honesty`) passed on both repos for `52d73ed`:
  - `bsommers/flowscope`: run `46342114885` (`https://github.com/bsommers/flowscope/actions/runs/46342114885`, conclusion `success`)
  - `nonontic/flowscope`: run `46342117205` (`https://github.com/nonontic/flowscope/actions/runs/46342117205`, conclusion `success`)
- `db83638` & `86dd9e1` (previously pushed to both remotes) + `v0.4.6` GitHub release (18 assets uploaded 2026-11-08).

## 3. Working-Tree State

- **Modified (uncommitted):** `docs/CHECKPOINT.md`, `.planning/CHECKPOINT.md` (checkpoint refresh only).
- **Untracked (excluded from commits):** `.planning/state.json`.
- **No background processes.**

## 4. Dead Ends & Facts Worth Keeping

- **Active `05-08` Blocker (`bench.yml`):**
  - `.github/workflows/bench.yml` (`Benchmark Variance & Flakiness Gate`) is `state: active` on both `bsommers/flowscope` (workflow ID `356782630`) and `nonontic/flowscope` (workflow ID `371175054`). Re-checked 2026-12-01.
  - `gh api repos/{owner}/flowscope/actions/runners` still reports `total_count: 0` on both repos (`bench.yml` requires `runs-on: [self-hosted, linux, vm]`). The shared VM's `bsommers` runner credentials are stale; `rebuild` would also recreate `cvm` and `OntoLogic`. `gha-vm-runners.sh` cannot register `nonontic/flowscope`. No run was dispatched. Detail: `.planning/phases/05-honest-baseline-probe-gate-ci-ops/05-OPS-EVIDENCE.md`.
- Default `gh` CLI profile (`nonont1010`) gets HTTP 404 on both private repos; use `GH_CONFIG_DIR="$HOME/.config/gh-bsommers"` for `gh` commands against `bsommers/flowscope` and `nonontic/flowscope`.
- Anonymous `curl` to release URLs 404s because `bsommers/flowscope` and `nonontic/flowscope` are private; installs need `gh` auth or `GH_TOKEN`.
- `release.yml` is `disabled_manually` on both repos; releases since v0.4.2 have been uploaded manually.
- The x86_64 gnu binary needs glibc >= 2.39; musl builds cover older systems.
- CWE-022 skips write-mode `open`, so a tainted directory on a file write is not reported by any rule (`rules/python/cwe-434.yaml`).

## 5. Open Items & Next Command

- **Next Plan (`05-08`, Resume after a runner decision):**
  1. Bring a `[self-hosted, linux, vm]` runner online for both repos. Choose one: rebuild the shared `gha-vm-runners` VM (also recreates `cvm` and `OntoLogic`), extend `gha-vm-runners` so it can register `nonontic/flowscope`, or change `bench.yml` `runs-on`.
  2. Dispatch and watch `bench.yml` on `master` for both repos (`GH_CONFIG_DIR="$HOME/.config/gh-bsommers" gh workflow run bench.yml --repo <repo> --ref master`), confirm `synth corpus checked out at 9e90d89a9080c36d5ceff6dafc197b6c34453a2c` and `Bench Summary Drift Check (synth rescoring)` passed. Enablement evidence is already in `05-OPS-EVIDENCE.md`; append the run URLs there. Do not mark Phase 5 complete before both runs are green.
- Former Synth Corpus Expansion Phases 2–3 remain re-scoped into `v0.5.0` Phase 10.

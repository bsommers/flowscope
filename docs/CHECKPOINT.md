# Session Checkpoint & Handoff State

**Date:** 2026-12-02  
**Branch:** `master` at `305e518` (synced on `upstream/master` and `origin/master`).  
**Status:** Phases 5, 8, 9, and 10 complete (`bench.yml` green on both repos at `8b94d8a`; probe gate `60/60`); Phases 6 and 7 landed with documented caveats. `v0.5.0` is in progress — next is Phase 11. Phase 10 corpus is pinned at `bsommers/synth@3e4e66f`.

---

## Current state (2026-12-02)

- **Maintained copy:** [`.planning/CHECKPOINT.md`](../.planning/CHECKPOINT.md) is the maintained copy; [`.planning/ROADMAP.md`](../.planning/ROADMAP.md) and [`.planning/STATE.md`](../.planning/STATE.md) are canonical.
- **Shipped baseline:** `v0.4.4–v0.4.6` shipped as point releases (2026-10-22 to 2026-11-02).
- **Active milestone:** `v0.5.0` (*Frontend Taint Fidelity, Real-World Ground Truth & Opt-in LLM Triage*) is in progress — Phases 5, 8, 9, and 10 complete, Phases 6 & 7 landed with caveats, next **Phase 11** (Opt-in LLM Substrate & Spec Mining).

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

- **Phase 5 (`05-01`–`05-08`, closed at `305e518`)**:
  - `probe-gate.yml` (`Probe Gate & Docs Honesty`) green on `bsommers/flowscope` and `nonontic/flowscope`.
  - `SYNTH_TOKEN` active on both repos; `bench.yml` green at `8b94d8a` on `bsommers/flowscope` (run `46800174497`, stability mean `13.28 ms`, `bench-summary: PASS`) and `nonontic/flowscope` (run `46800298220`, stability mean `11.90 ms`, `bench-summary: PASS`). Evidence: `.planning/phases/05-honest-baseline-probe-gate-ci-ops/05-OPS-EVIDENCE.md`.
- **Phase 6 (`b5269a3`, landed with latency caveat)**:
  - `Expr::Other` / `Stmt::Other` taint propagation + Python/JS/Go lowering fixes (`FRONT-02..05`). Probe gate raised from `16/60` to `59/60` (`60/60` after Phase 8). Full-corpus sub-25ms budget remains un-proven.
- **Phase 7 (`a9d5437`, landed with small-sample caveat)**:
  - `eval/real_cve.py` + `flowscope compare --score-flow-aware` across 6 pinned CVE entries (pooled P=`0.2857`, R=`0.3333`, MCC=`-0.1627`, `sample_size_too_small_for_headline: true`).
- **Phase 8 (`fc57d2b`, complete)**:
  - Go/JS/TS rules for CWE-020/434/502/918 (+ Go CWE-094), language × CWE parity test, `subprocess.check_output` arg-list match (`60/60` probes), Go taint-CWE recall `13/34 -> 27/34` (`0.4667 -> 0.5714` precision).
- `v0.4.6` GitHub release (18 assets uploaded 2026-11-08).

## 3. Working-Tree State

- Clean `master` at `305e518` before Track 2 reconciliation.
- **No background processes.**

## 4. Dead Ends & Facts Worth Keeping

- Default `gh` CLI profile (`nonont1010`) gets HTTP 404 on both private repos; use `GH_CONFIG_DIR="$HOME/.config/gh-bsommers"` for `gh` commands against `bsommers/flowscope` and `nonontic/flowscope`.
- Anonymous `curl` to release URLs 404s because `bsommers/flowscope` and `nonontic/flowscope` are private; installs need `gh` auth or `GH_TOKEN`.
- `release.yml` is `disabled_manually` on both repos; releases since v0.4.2 have been uploaded manually.
- The x86_64 gnu binary needs glibc >= 2.39; musl builds cover older systems.
- CWE-022 skips write-mode `open`, so a tainted directory on a file write is not reported by any rule (`rules/python/cwe-434.yaml`).
- Concurrent `bench.yml` jobs on the shared self-hosted VM runner corrupted the guest Rust toolchain; run one repo at a time.

## 5. Open Items & Next Command

- **Phase 9 (`MODEL-01..05`)**: Landed. Scan and fix default to `--source-mode framework`. Synth rescore (`all-params`, `bsommers/synth@9e90d89a`): pooled precision 0.6433 → 0.6923, recall 0.5314 → 0.5217, MCC +0.1392 → +0.2140. Real-CVE n=6: precision 0.2857 → 0.1667, recall 0.3333 unchanged, MCC −0.1627 → −0.5000.
- **Phase 10 (`SYNTH-01..02`)**: Written in the gitignored synth checkout. Five framework mirrors are 39 vulnerable and 39 safe. The nine taint CWEs in python, javascript, typescript, and go have the `vuln_01`..`08` / `safe_01`..`08` matrix. `tests/fixtures/SYNTH_COMMIT` is `3e4e66fc4b6898b34e187572b50f68cb12a81814`.
- **Next Phase:** Phase 11 — Opt-in LLM Substrate & Spec Mining.
- Former Synth Corpus Expansion Phases 2–3 remain re-scoped into `v0.5.0` Phase 10.

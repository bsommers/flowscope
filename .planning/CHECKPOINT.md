# Session Checkpoint & Handoff State

**Date:** 2026-11-02 (current state reconciled 2026-11-19)  
**Branch:** `master`  
**Status:** All local checks pass (100% tests, 0 warnings, 0 syntax errors, 0 underpowered strata)  

---

## Current state (2026-11-19)

- **Shipped baseline:** `v0.4.4–v0.4.6` shipped as point releases (2026-10-22 to 2026-11-02).
- **Active milestone:** `v0.5.0` (*Frontend Taint Fidelity, Real-World Ground Truth & Opt-in LLM Triage*) is in progress, currently **Phase 5** (Honest Baseline, Probe Gate & CI Ops).
- **Canonical sources:** [`.planning/ROADMAP.md`](ROADMAP.md) and [`.planning/STATE.md`](STATE.md) are canonical.

---

## 1. Goal & User Decisions (Verbatim)

1. **"work issue #12 / make a super-sick graphical logo and icons for this. about the github about sections / commit, push, and synch upstream and remotes to nonontic org"**
2. **"should we add Matthew's Correlation Coefficient to the performance and benchmarking? do any of the languages need more samples in synth for better statistical coverage ?"**
3. **"yes. then write a plan in synth to expand corpus fixtures. it has to be meaningful, not just copies of the same weaknesses."**

---

## 2. Accomplishments This Session

1. **Issue #12 Completed & Verified**:
   - Expanded the two bundled sample datasets (`eval/data/sample_diversevul.jsonl` and `eval/data/sample_primevul.jsonl`) from low-sample strata ($n \le 4$) to 720 samples each ($n=40$ vulnerable and $n=40$ safe samples per covered CWE across all 9 supported CWEs, satisfying $n \ge 39$) as **synthetic smoke data** (template-generated; see [`eval/data/README.md`](../eval/data/README.md)), not real-world CVE data.
   - Executed `flowscope-eval power --report ... --margin 0.15 --fail-on-underpowered` on both sample datasets as a statistical-power plumbing check, confirming 0 underpowered strata and Wilson confidence interval margins $\le \pm 0.044 \le \pm 0.150$. The 100% precision and recall observed on these files is synthetic-smoke behaviour that carries no real-world evidential weight; real-world CVE data arrives in `v0.5.0` Phase 7.
   - Added automated test `test_held_out_dataset_slices_meet_sample_size_target` in `eval/tests/test_power.py`.
   - Closed `bsommers/flowscope#12`, `bsommers/flowscope#15`, and `nonontic/flowscope#8`.

2. **Official High-Tech Cybernetic Branding & Vector Assets**:
   - Designed official vector assets in `assets/` (`flowscope-logo.svg`/`.png`, `flowscope-banner.svg`/`.png`, `flowscope-icon.svg`/`.png`, multi-res PNGs `256`–`16`px, and `favicon.ico`).
   - Created `docs/GITHUB_ABOUT.md` reference and synchronized GitHub "About" descriptions, homepage URLs, and topics across both `bsommers/flowscope` and `nonontic/flowscope` via `gh repo edit`.

3. **End-to-End Matthews Correlation Coefficient (MCC) Integration**:
   - Extended `src/report/compare.rs` (`compute_mcc`, `score_against_gold_with_negatives`, `count_negative_controls`, `true_negatives` and `mcc` fields on `ScannerBenchmarkEntry` and `GoldStandardMetrics`, and `MCC` columns in text, Markdown, and HTML comparative reports).
   - Added `mcc` calculation to `_stratum` and `MCC` column to `render_power_markdown` in `eval/power.py`.
   - Added `mcc` to overall `jq` summary and per-CWE TSV table in `scripts/run_benchmark.sh`.
   - Added `TN` and `MCC` columns to multi-scanner benchmark matrices in `docs/BENCHMARK_REPORT.md` and `README.md`.

4. **Synth Corpus Statistical Power Expansion Plan & Phase 1 Execution**:
   - Audited all 17 language directories in `synth` (`tests/fixtures/synth/corpus/`) for sample counts ($n_{\text{vuln}}$, $n_{\text{safe}}$, per-CWE strata).
   - Authored `docs/CORPUS_EXPANSION_PLAN.md` in `synth` and `docs/SYNTH_CORPUS_EXPANSION_PLAN.md` in `flowscope`, specifying a 5-dimensional structural diversity matrix (`D1` Ecosystem Sink Breadth, `D2` Collection & Container Flow Depth, `D3` Class & Instance Mutation State, `D4` Dynamic Dispatch & Async/Interface Resolution, `D5` Entrypoint, DTO & Sanitizer Trap Nuance) and 3-phase execution plan with AST structural novelty gates (`J(T_a, T_b) < 0.65`).
   - **Executed Phase 1 across all 12 core languages ($n_{\text{vuln}} \ge 39, n_{\text{safe}} \ge 39$)**:
     - Added 53 structurally distinct negative controls and 7 Solidity interprocedural/cross-file depth samples across `python` ($26 \rightarrow 39$ safe), `go` ($30 \rightarrow 39$ safe), `java` ($30 \rightarrow 39$ safe), `typescript` ($35 \rightarrow 39$ safe), `php` ($35 \rightarrow 39$ safe), `javascript` ($37 \rightarrow 39$ safe), and `solidity` ($32 \rightarrow 39$ vuln, $27 \rightarrow 39$ safe).
     - Regenerated `corpus/solidity/gold.sarif.json` (39 findings) and updated SHA-256 contract pins.

5. **Full Verification Suite Passed**:
   - `cargo test`: 100% passing (including `test_compute_mcc_extremes_and_degenerate_denominators`, `us_compare_reports`, and `test_benchmark_scoring_gate`).
   - `cargo clippy --all-targets -- -D warnings`: 0 warnings.
   - `pytest -q eval/tests` (`flowscope`): 81 passed in 0.26s (100%).
   - `pytest -q tests/` (`synth`): 579 passed in 6.07s (100%).
   - Polyglot fixture validation (`scripts/audit_compilation.sh`): 923/923 passed (100%).

---

## 3. Working-Tree State & Next Steps

- **Branch:** `master` (release `v0.4.6` pushed to `upstream` and `origin` and published on GitHub 2026-11-03; assets uploaded 2026-11-08; `master` at `86dd9e1` on both remotes; 8 local v0.5.0 planning commits up to `dc47346` plus uncommitted Phase 5 plans `05-01`–`05-07`).
- **Background Tasks:** None running.
- **Next Step (Phase 5 of `v0.5.0`):** Execute `05-08` (commit/push Phase 5 with authorization, configure `SYNTH_TOKEN` on both repos, verify `bench.yml` & `probe-gate.yml` green). See `docs/CHECKPOINT.md`. Former Synth Corpus Expansion Phases 2–3 were re-scoped into `v0.5.0` Phase 10.

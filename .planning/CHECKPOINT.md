# Session Checkpoint & Handoff State

**Date:** 2026-12-25  
**Branch:** `master`, one docs-only commit past the tag `v0.5.0`  
**Status:** `v0.4.4–v0.4.6` shipped; `v0.5.0` shipped (all 8 phases 5–12 complete, pre-release caveats closed, `synth@3e4e66f` rescored); `v0.6.0` is in progress (`LANG-01` Java frontend).

---

## Current state (2026-12-25)

- **Shipped baseline:** `v0.4.4–v0.4.6` shipped as point releases (2026-10-22 to 2026-11-02); `v0.5.0` (*Frontend Taint Fidelity, Real-World Ground Truth & Opt-in LLM Triage*) shipped (`2026-12-25`).
- **Active milestone:** `v0.6.0` (`LANG-01` Java frontend) is in progress. Phase 13 has no phase directory, context, or plan yet.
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

- **Branch:** `master`, one docs-only commit past the tag `v0.5.0`. The tagged commit follows `2e30cad` and `f294cef`, which were replayed onto `upstream/master` at `e6f524a` (which added `.github/CODE_OF_CONDUCT.md` and `.github/CONTRIBUTING.md`). Do not force-push over the rewritten history. The sections above this one record the `v0.4.6`-era session and are kept as history.
- **Phases 5–8 Landed:**
  - **Phase 5 (`BASE-01..04`, `FRONT-01`, `OPS-01`)**: Complete. `SYNTH_TOKEN` active and `bench.yml` green on `bsommers/flowscope` (run `46800174497`, stability mean `13.28 ms`) and `nonontic/flowscope` (run `46800298220`, stability mean `11.90 ms`) at `8b94d8a`.
  - **Phase 6 (`FRONT-02..06`)**: Complete (`b5269a3`, latency closed in `2e30cad`); probe gate `60/60` (Python `24/24`, JS `20/20`, Go `16/16`). Release-binary medians: `tests/fixtures/interprocedural/` `7.47 ms`, 60-probe suite `17.63 ms`, `tests/fixtures/corpus/` `26.80 ms`, 242–331-file `synth@3e4e66f` corpora `54.5–200.1 ms`.
  - **Phase 7 (`TRUTH-01..05`)**: Complete (`a9d5437`, expanded in `f294cef`); shared `--score-flow-aware` matcher and deterministic scoring across 24 pinned real-CVE entries, 6 per language (pooled P=`0.0465`, R=`0.0833`, MCC=`-0.7879`; `sample_size_too_small_for_headline: false`).
  - **Phase 8 (`RULE-01..03`)**: Complete (`fc57d2b`); Go/JS/TS rule packs for CWE-020/434/502/918 (+ Go CWE-094), language × CWE parity test, Go taint-CWE recall `13/34 -> 27/34` (`0.4667 -> 0.5714` precision).
- **Phase 9 (`MODEL-01..05`)**: Landed. Scan and fix default to `--source-mode framework`. Synth rescore (`all-params`, `bsommers/synth@9e90d89a`): pooled precision 0.6433 → 0.6923, recall 0.5314 → 0.5217, MCC +0.1392 → +0.2140. Real-CVE n=6: precision 0.2857 → 0.1667, recall 0.3333 unchanged, MCC −0.1627 → −0.5000.
- **Phase 10 (`SYNTH-01..02`)**: Rescored in the release commit (`TP/FP/FN/TN 181/54/314/390`, P=`0.7702`, R=`0.3657`, MCC=`+0.2813`). Written in the gitignored synth checkout. Five framework mirrors are 39 vulnerable and 39 safe. The nine taint CWEs in python, javascript, typescript, and go have `vuln_01`..`vuln_08` and `safe_01`..`safe_08`. Local power gate passed (`required n = 39`). `tests/fixtures/SYNTH_COMMIT` is `3e4e66fc4b6898b34e187572b50f68cb12a81814`.
- **Phase 11 (`LLM-01..03`, `LLM-06`, `MODEL-06`)**: Pushed in `cd5fb2d`. `flowscope scan` does not call the layer. `flowscope llm verdict` caches by finding, code context, model, and prompt version. Ollama is the default local provider. Mined YAML stays unloaded until `flowscope-mined-unreviewed: true` is removed. See `docs/LLM.md`.
- **Phase 12 (`LLM-04`, `LLM-05`)**: Pushed in the same commit. `flowscope llm detect` covers CWE-862, 863, 306, 287, 269, 352, and 276 using `context.rs` slices (`9/14 = 0.6429` Python gold detection rate, `precision 0.2571`, file-level `TN 4/11`, `MCC -0.2584`). `flowscope llm triage` annotates SARIF under `properties["flowscope.llmTriage"]` without deleting any finding (`n=6`: precision `0.1667 -> 0.1818`, recall loss `0.0000`). With the layer off, scan SARIF omits result `properties`.
- **Verification (2026-12-25, release tree):** `cargo clippy --all-targets -- -D warnings`, `cargo test`, the 60-probe gate, `bench-summary --check`, `bench-render --check`, `check-claims`, the planning and version sync scripts, and `pytest -q eval/tests` all exited 0. Counts are in [`docs/HANDOFF.md`](../docs/HANDOFF.md).
- **Release binaries:** the `v0.5.0` GitHub release was published on both repos on 2026-12-25 with 18 assets each. `release.yml` is still disabled on both repos, so each release is a manual `./scripts/package_release.sh --all-targets` run. See [`docs/HANDOFF.md`](../docs/HANDOFF.md) for the steps and the open items.
- **Next Step:** `git status -sb && git describe --tags` — expect a clean `master` one docs-only commit past `v0.5.0` (`v0.5.0-1-g…`) on both remotes. Then `/gsd-discuss-phase 13` for `LANG-01` (Java). Do not force-push.

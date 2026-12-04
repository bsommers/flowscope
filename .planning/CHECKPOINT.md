# Session Checkpoint & Handoff State

**Date:** 2026-12-04  
**Branch:** `master` at `55fde01` (synced on `upstream/master` and `origin/master`; dirty working tree with uncommitted Phase 11 & Phase 12 work; 27 format-only diffs reverted)  
**Status:** IN PROGRESS — ready for commit review. Phases 5, 8, 9, 10, 11, and 12 complete (`bench.yml` green on both repos at `8b94d8a`; probe gate `60/60`); Phases 6 and 7 landed with documented caveats. `v0.4.4–v0.4.6` shipped; `v0.5.0` is in progress (all 8 planned phases landed, awaiting commit/caveat review). Phase 10 corpus is pinned at `bsommers/synth@3e4e66f`.

---

## Current state (2026-12-04)

- **Shipped baseline:** `v0.4.4–v0.4.6` shipped as point releases (2026-10-22 to 2026-11-02).
- **Active milestone:** `v0.5.0` (*Frontend Taint Fidelity, Real-World Ground Truth & Opt-in LLM Triage*) is in progress — Phases 5, 8, 9, 10, 11, and 12 complete, Phases 6 & 7 landed with caveats.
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

- **Branch:** `master` (`55fde01`, synced on `upstream/master` and `origin/master`; dirty working tree with uncommitted Phase 11 work).
- **Phases 5–8 Landed:**
  - **Phase 5 (`BASE-01..04`, `FRONT-01`, `OPS-01`)**: Complete. `SYNTH_TOKEN` active and `bench.yml` green on `bsommers/flowscope` (run `46800174497`, stability mean `13.28 ms`) and `nonontic/flowscope` (run `46800298220`, stability mean `11.90 ms`) at `8b94d8a`.
  - **Phase 6 (`FRONT-02..06`)**: Landed (`b5269a3`); probe gate `60/60` (Python `24/24`, JS `20/20`, Go `16/16` after Phase 8 `check_output` fix). Caveat: sub-25ms full-corpus latency budget on benchmark fixtures was not re-proven.
  - **Phase 7 (`TRUTH-01..05`)**: Landed (`a9d5437`); shared `--score-flow-aware` matcher and deterministic scoring across 6 pinned real-CVE entries (pooled P=`0.2857`, R=`0.3333`, MCC=`-0.1627`; `sample_size_too_small_for_headline: true`).
  - **Phase 8 (`RULE-01..03`)**: Complete (`fc57d2b`); Go/JS/TS rule packs for CWE-020/434/502/918 (+ Go CWE-094), language × CWE parity test, Go taint-CWE recall `13/34 -> 27/34` (`0.4667 -> 0.5714` precision).
- **Phase 9 (`MODEL-01..05`)**: Landed. Scan and fix default to `--source-mode framework`. Synth rescore (`all-params`, `bsommers/synth@9e90d89a`): pooled precision 0.6433 → 0.6923, recall 0.5314 → 0.5217, MCC +0.1392 → +0.2140. Real-CVE n=6: precision 0.2857 → 0.1667, recall 0.3333 unchanged, MCC −0.1627 → −0.5000.
- **Phase 10 (`SYNTH-01..02`)**: Written in the gitignored synth checkout. Five framework mirrors are 39 vulnerable and 39 safe. The nine taint CWEs in python, javascript, typescript, and go have `vuln_01`..`vuln_08` and `safe_01`..`safe_08`. Local power gate passed (`required n = 39`). `tests/fixtures/SYNTH_COMMIT` is `3e4e66fc4b6898b34e187572b50f68cb12a81814`.
- **Phase 11 (`LLM-01..03`, `LLM-06`, `MODEL-06`)**: Implemented, not committed. HEAD is `55fde01`. `flowscope scan` does not call the layer. `flowscope llm verdict` caches by finding, code context, model, and prompt version. Ollama is the default local provider. Mined YAML stays unloaded until `flowscope-mined-unreviewed: true` is removed. See `docs/LLM.md` and `docs/HANDOFF.md`.
- **Phase 12 (`LLM-04`, `LLM-05`)**: Implemented and measured against local Ollama (`qwen2.5-coder:7b`), not committed. `flowscope llm detect` detects authorization-family CWEs (`862`, `863`, `306`, `287`, `269`, `352`, `276`) using `context.rs` slices (`9/14 = 0.6429` Python gold detection rate, `precision 0.2571`, file-level `TN 4/11`, `MCC -0.2584`). `flowscope llm triage` annotates SARIF under `properties["flowscope.llmTriage"]` without deleting any finding (`n=6` real-CVE feasibility set: precision `0.1667 -> 0.1818` (`+0.0151`), recall `0.3333` (`0.0000` loss), MCC `-0.5000 -> -0.4848`). With the LLM layer off, `flowscope scan` omits `properties` so scan SARIF is unchanged.
- **Working tree:** Dirty on `master` (27 accidental format-only diffs from Phase 11 reverted cleanly). Phase 11 + 12 code lives in `src/llm/`, `src/cli/llm.rs`, `src/cli/args.rs`, `src/remediation/`, `src/sarif/`, `src/rules/loader.rs`, `eval/llm_phase12.py`, and planning/doc updates. Local verification green: `cargo clippy --all-targets -- -D warnings` (0 warnings), `cargo test` (230 lib + all integration/contract suites), `pytest -q eval/tests` (123 passed), `bash scripts/check_planning_sync.sh`, `python3 eval/harness.py check-claims --root .` (0 violations).
- **Next Step:** Review `git status -s` and authorize committing/syncing Phases 11–12, then decide on pre-`v0.5.0` caveats (Phase 6 latency, Phase 7 `n=6`, Phase 10 `@3e4e66f` rescore) vs cutting `v0.5.0` and starting `LANG-01` (Java).

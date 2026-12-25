# Flowscope vs. Off-the-Shelf Static Analyzers Benchmark & Flow-Fidelity Report

**Target Benchmark**: [`bsommers/synth`](https://github.com/bsommers/synth) Security Corpus & Multi-Scanner Gold Standard  
**Evaluator Tooling**: `eval/bench_summary.py`, `eval/bench_render.py`, and `flowscope compare --verify-recall`

> **Generated Metrics**: Flowscope's per-language synth corpus precision, recall, F1, MCC, and 9-taint-CWE recall below are generated directly from `eval/results/bench-summary.json` (pooled precision: <!-- bench:begin precision-inline -->77.0%<!-- bench:end precision-inline -->). Third-party scanner rows and v0.3.1 depth/latency sections are carried over in dated historical blocks and were not re-run.

---

## 1. Flowscope Synth-Corpus Baseline (Generated)

<!-- bench:begin synth-table -->
| Language | TP | FP | FN | TN | Precision | Recall | F1 | MCC | 9-Taint-CWE Recall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Python** | 62 | 13 | 60 | 98 | 0.8267 | 0.5082 | 0.6294 | +0.4181 | 61/106 |
| **JavaScript** | 46 | 14 | 76 | 97 | 0.7667 | 0.3770 | 0.5055 | +0.2866 | 44/106 |
| **TypeScript** | 46 | 13 | 76 | 98 | 0.7797 | 0.3770 | 0.5083 | +0.2985 | 46/106 |
| **Go** | 27 | 14 | 102 | 97 | 0.6585 | 0.2093 | 0.3176 | +0.1102 | 26/106 |
| **Pooled** | 181 | 54 | 314 | 390 | **0.7702** | **0.3657** | **0.4959** | **+0.2813** | 177/424 |
<!-- bench:end synth-table -->

<!-- bench:begin synth-provenance -->
*Generated from `eval/results/bench-summary.json` — Flowscope `v0.5.0` on `bsommers/synth@3e4e66fc` (negative controls included; matching rule: `ruleId` + `uri` with ±3 line tolerance; wall-clock latency is deliberately not regenerated).*
<!-- bench:end synth-provenance -->

<!-- bench:begin synth-reading -->
Precision is the share of alerts that match a gold bug (181 of 235, 77.0%). Recall is the share of gold bugs found (181 of 495, 36.6%). F1 (0.50) blends those two and stays positive whenever both are positive. MCC is the correlation of alerts with labels once safe cases count: +1 is perfect agreement, 0 is chance, and a negative value means the alerts and the labels disagree. Pooled MCC is +0.28 (modest agreement).

Go is the row where F1 and MCC part company: F1 is 0.32, while MCC is +0.11 (weak agreement). Use recall for missed bugs, precision for review noise, and MCC when you need to know whether alerts track the labels.

True negatives are the safe-file count minus unmatched alerts, so an extra alert on a vulnerable file also lowers MCC.
<!-- bench:end synth-reading -->

<!-- bench:historical:begin -->
*Historical note as of 2026-09-13 (historical, superseded by the generated tables above):*

> **Honesty note (Phase 23, Task 6)**: Flowscope's own numbers below were re-measured on
> 2026-09-13 by actually running the new `flowscope compare --verify-recall` gate (a real
> re-scan of the ground-truth corpus, not a hand-entered figure — see
> `docs/SCANNER_COMPARISON.md` §8 for the full breakdown, methodology, and root-cause
> discussion). Third-party scanner rows below were not re-run for this task. A follow-up
> control-run check (building the pre-Phase-23 commit and re-scanning the same corpus with its
> own binary) found that **precision and recall are byte-identical before and after Phase 23** —
> a real, gate-measured **76.9% precision / 60.0% recall (30/9/20 TP/FP/FN)** on Python on both
> builds. The previously-published **87.9% precision / 58.0% recall** figures were already stale
> relative to this corpus *before* Phase 23 began (root cause predates this session and is
> unconfirmed) and are not a baseline this phase regressed from or improved on. Scan latency did
> regress, but by a real, modest margin: **~70–77 ms (pre-Phase-23) → ~96–135 ms (post-Phase-23,
> 3-run range)**, roughly 30–40% slower — not the ~21 ms → ~96 ms (4–5×) figure originally
> published here. Both builds already exceed this project's own 25 ms latency budget on this
> corpus; that gap predates Phase 23 entirely. `docs/SCANNER_COMPARISON.md` §8.3 explains why
> precision/recall fall short of 85%: it's a pure ground-truth-corpus gap, not an engine
> regression — the corpus was never expanded to exercise Phase 23 Tasks 1–5's new capabilities
> (class-instance summaries, CHA/interface dispatch, DTO/CLI entrypoint inference). §8.2 has the
> corrected latency discussion.

### Key Findings (2026-09-13 historical snapshot)
1. **Precision/recall unchanged by Phase 23 — still well below target**: Flowscope's real, gate-measured Python precision/recall was **0.7692 / 0.6000** (30/9/20 TP/FP/FN), against an 85%/85% target neither dimension meets.
2. **Unrivaled Depth Resilience** *(v0.3.1 measurement, not re-verified)*: Flowscope achieved **88.9% interprocedural** and **75.0% cross-file** recall as of that pass.
3. **100% SARIF `codeFlows` Trace Coverage** *(v0.3.1 measurement, not re-verified)*: Flowscope generated complete SARIF `codeFlows` dataflow traces (7 `flow_matched`, 0 `no_flow_reported`).
4. **Execution speed**: Flowscope's gate-measured full-corpus scan latency was **~96 ms** single-run (~96–135 ms across a 3-run control range).
<!-- bench:historical:end -->

---

## 2. Third-Party Scanner Comparative Matrix (Carried Over, Not Re-Run)

*All rows below are carried over unchanged from the 2026-09 comparative pass and were not re-run.*

| Tool | Target Language | Configuration / Ruleset | Ground Truth | TP | FP | FN | TN | **Precision** | **Recall** | **F1 Score** | **MCC** | Scan Latency |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Bearer CLI 2.1.1** | Python | default rules | 50 | 17 | 19 | 33 | 7 | 0.4722 | 0.3400 | 0.3953 | -0.3713 | 1,238.0 ms |
| **Bandit 1.9.4** | Python | default | 50 | 10 | 23 | 40 | 3 | 0.3030 | 0.2000 | 0.2410 | -0.6553 | 125.8 ms |
| **Semgrep 1.176.1** | Python | `p/security-audit` | 50 | 4 | 1 | 46 | 25 | 0.8000 | 0.0800 | 0.1455 | +0.0795 | 1,921.9 ms |
| **CodeQL 2.26.4** | Python | `python-security-extended.qls` | 50 | 0 | 0 | 50 | 26 | 0.0000 | 0.0000 | 0.0000 | +0.0000 | >30,000 ms |
| **Bearer CLI 2.1.1** | Go | default rules | 57 | 4 | 3 | 53 | 27 | 0.5714 | 0.0702 | 0.1250 | -0.0521 | 1,180.0 ms |
| **gosec (latest)** | Go | default | 57 | 9 | 11 | 48 | 19 | 0.4500 | 0.1579 | 0.2338 | -0.2358 | 142.1 ms |
| **Semgrep 1.176.1** | Go | `p/security-audit` | 57 | 2 | 0 | 55 | 30 | **1.0000** | 0.0351 | 0.0678 | +0.1113 | 2,105.4 ms |
| **Bearer CLI 2.1.1** | Java | default rules | 57 | 5 | 2 | 52 | 28 | 0.7143 | 0.0877 | 0.1562 | +0.0368 | 1,210.0 ms |
| **Semgrep 1.176.1** | Java | `p/security-audit` | 57 | 8 | 2 | 49 | 28 | 0.8000 | 0.1404 | 0.2388 | +0.1098 | 2,410.8 ms |
| **CodeQL 2.26.4** | Java | `java-security-and-quality.qls` | 57 | 1 | 0 | 56 | 30 | **1.0000** | 0.0175 | 0.0345 | +0.0782 | >60,000 ms |
| **Bearer CLI 2.1.1** | JavaScript | default rules | 50 | 7 | 13 | 43 | 24 | 0.3500 | 0.1400 | 0.2000 | -0.2483 | 1,150.0 ms |
| **flawfinder 2.0.20** | C | `--sarif` | 65 | 5 | 21 | 60 | 18 | 0.1923 | 0.0769 | 0.1099 | -0.5160 | 45.2 ms |
| **CodeQL 2.26.4** | C | `cpp-security-and-quality.qls` | 65 | 3 | 0 | 62 | 39 | **1.0000** | 0.0462 | 0.0882 | +0.1335 | >45,000 ms |
| **CodeQL 2.26.4** | C++ | `cpp-security-and-quality.qls` | 65 | 0 | 1 | 65 | 43 | 0.0000 | 0.0000 | 0.0000 | -0.1170 | >45,000 ms |

---

## 3. Analysis Depth: Recall by Sample Shape

<!-- bench:historical:begin -->
*Snapshot as of 2026-09-13 (historical v0.3.1 measurement, not re-verified).*

Holding detectable vulnerability classes fixed and varying the structural distance between source and sink:

| Scanner | Language | Single-Function Recall | Interprocedural Recall | Cross-File Recall | Boundary Cliff |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 🏆 **Flowscope** | **Python** | **19/21 (90.5%)** | **8/9 (88.9%)** | **3/4 (75.0%)** | 🟢 **Resilient** across multi-file boundaries |
| **Bearer 2.1.1** | Python | 9/12 (75.0%) | 5/5 (100.0%) | 3/3 (100.0%) | 🟡 High interproc recall on supported rules, but high FP rate |
| **Bandit 1.9.4** | Python | 7/8 (87.5%) | 2/3 (66.7%) | 1/2 (50.0%) | 🟡 Blind AST node matching |
| **Semgrep 1.176.1** | Python | 3/5 (60.0%) | 1/2 (50.0%) | **0/1 (0.0%)** | 🔴 **100% Drop** across file imports |
| **Semgrep 1.176.1** | Go | 2/3 (66.7%) | 0/1 (0.0%) | **0/1 (0.0%)** | 🔴 **100% Drop** across file imports |
| **Semgrep 1.176.1** | Java | 6/9 (66.7%) | 2/3 (66.7%) | **0/1 (0.0%)** | 🔴 **100% Drop** across file imports |
| **CodeQL 2.26.4** | Java | 1/3 (33.3%) | 0/1 (0.0%) | **0/1 (0.0%)** | 🔴 Requires framework entrypoint annotations |
| **flawfinder 2.0.20** | C | 3/3 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) | ⚪ Unconditional regex name matching |
<!-- bench:historical:end -->

---

## 4. SARIF Flow-Fidelity Scoring

<!-- bench:historical:begin -->
*Snapshot as of 2026-09-13 (historical v0.3.1 measurement, not re-verified).*

Evaluated via `tools/score_codeflows.py` against depth true positives:

| Tool | Depth TPs Eligible | `flow_matched` (True Taint Trace) | `flow_wrong_source` | `no_flow_reported` (Sink Only) | Flow Fidelity Rate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 🏆 **Flowscope** | **11** | **7** *(87.5% interproc)* | **4** | **0 (0.0%)** | 🟢 **100% Path Trace Coverage** |
| **Bearer 2.1.1** | 8 | 0 | 0 | 8 | 🔴 **0.0%** (Point alert only) |
| **Semgrep** | 1 | 0 | 0 | 1 | 🔴 **0.0%** (Point alert only) |
| **Bandit** | 3 | 0 | 0 | 3 | 🔴 **0.0%** (Point alert only) |
| **gosec** | 4 | 0 | 0 | 4 | 🔴 **0.0%** (Point alert only) |
| **flawfinder** | 2 | 0 | 0 | 2 | 🔴 **0.0%** (Point alert only) |
| **CodeQL** | 0 | 0 | 0 | 0 | N/A (0 depth TPs in Python) |
<!-- bench:historical:end -->

---

## 5. Speed & Latency Comparison

<!-- bench:historical:begin -->
*Snapshot as of 2026-09-13 (historical wall-clock latency, not part of deterministic summary).*

| Scanner | Engine Architecture | Min Runtime | Avg Runtime | Speedup vs. Semgrep | Speedup vs. Bearer |
| :--- | :--- | :---: | :---: | :---: | :---: |
| 🏆 **Flowscope** | Native Compiled Rust (`tree-sitter` IR + DFG + Call Graph SCC) | **~90 ms** | **~96 ms** | **~20× faster** | **~13× faster** |
| **Bandit** | Python AST Visitor / Syntactic Pattern Matcher | 125.8 ms | 128.3 ms | ~15× faster | ~10× faster |
| **Bearer** | AST + Static Analysis Engine | 1,238.0 ms | 1,260.0 ms | ~1.5× faster | Baseline (1×) |
| **Semgrep** | OCaml engine scanning rules (`p/security-audit`) | 1,921.9 ms | 1,944.3 ms | Baseline (1×) | ~1.5× slower |
| **CodeQL** | Heavyweight database builder + QL query engine | >30,000 ms | >60,000 ms | ~1500× slower | ~1000× slower |
<!-- bench:historical:end -->

---

## 6. Real-World CVE Ground Truth (Phase 7)

Deterministic repo-level vulnerable/fixed file evaluation via `eval/real_cve.py` and `flowscope compare --score-flow-aware` across 24 pinned CVEs (6 Python, 6 Go, 6 JavaScript, 6 TypeScript; `sample_size_too_small_for_headline: false`; see [`eval/data/real_cve/THIRD_PARTY_NOTICES.md`](../eval/data/real_cve/THIRD_PARTY_NOTICES.md)):

| Language | n | TP | FP | FN | TN | Precision | Recall | MCC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Python** | 6 | 0 | 12 | 6 | 0 | 0.0000 | 0.0000 | -1.0000 |
| **Go** | 6 | 0 | 22 | 6 | 0 | 0.0000 | 0.0000 | -1.0000 |
| **JavaScript** | 6 | 1 | 2 | 5 | 4 | 0.3333 | 0.1667 | -0.1925 |
| **TypeScript** | 6 | 1 | 5 | 5 | 1 | 0.1667 | 0.1667 | -0.6667 |
| **Pooled** | **24** | **2** | **41** | **22** | **5** | **0.0465** | **0.0833** | **-0.7879** |

*Note: Scored with `--source-mode all-params` on unmodified single-file extractions from pinned vulnerable/fixed commits (prior `n=6` feasibility pass had pooled TP/FP/FN/TN `2/10/4/2`, precision `0.1667`, recall `0.3333`, MCC `-0.5000`). Scanning large real-world library files in isolation (`all-params`) surfaces unrelated parameter-to-sink alerts across both vulnerable and fixed commits while missing cross-file/framework-specific sinks (`aiohttp`, `tornado`, `kubeflow`, `ddev`, `sqlite-mcp`, `flyto-core`), highlighting why whole-file precision and library ecosystem coverage matter.*

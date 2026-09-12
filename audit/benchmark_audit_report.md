# Flowscope Benchmark & Corpus Audit Report

**Audit Target:** [`flowscope`](file:///home/bill/src/security/testing/flowscope) (`eval/` harness & benchmark suites)  
**Evaluator Tooling:** `audit_compilation.sh`, `power_analysis.py`, `stress_evaluator.py`, `pytest`  
**Status:** 54/54 Eval Tests Passing (100%), 125/125 Rust Suites Passing (100%)  

---

## 1. Executive Summary

A comprehensive 4-pillar adversarial audit was performed across Flowscope's evaluation harness (`eval/`), benchmark datasets (`DiverseVul`, `PrimeVul`, `CVEfixes`), and scoring metrics.

```mermaid
flowchart TD
    A["Benchmark Audit Engine"] --> B["1. Evaluator Tooling Audit"]
    A --> C["2. Ground Truth & Corpus Audit"]
    A --> D["3. Statistical Rigor Audit"]
    A --> E["4. Contamination & Threat Audit"]

    B --> F["SARIF Location Parser & URI Normalization"]
    C --> G["105 Corpus Syntax & Twin Integrity"]
    D --> H["Wilson Score CIs & Power Analysis"]
    E --> I["Zero Leakage & CV <= 1.6% Stability"]
```

---

## 2. Four-Pillar Audit Findings

### Pillar 1: Evaluator Engine & Tooling Audit
* **[Defect Fixed] SARIF ThreadFlow Message Extraction (`eval/flowscope_runner.py`)**:
  - *Problem:* Emitted SARIF v2.1.0 nests step messages under `threadFlowLocation.location.message.text`. The runner previously looked directly under `loc["message"]["text"]`, causing `KeyError: 'message'` across 9 integration test suites.
  - *Fix:* Added defensive nested message extraction (`loc_obj.get("message") or loc.get("message")`) and added `Finding.source_step` property.
  - *Verification:* 54/54 eval unit and integration tests passing.
* **Shotgun Scanner Resistance**:
  - Evaluator strictly pairs findings with sample boundaries ($\pm 3$ lines). Uncorrelated alerts are penalized as False Positives, preventing gameability.

### Pillar 2: Ground Truth & Vulnerability Audit
* **Compilation & Syntax Audit (`scripts/audit_compilation.sh`)**:
  - 105 corpus files audited across Python, JavaScript, Go, and C.
  - 104/104 standard fixtures compile with zero syntax errors (1 expected failure on `tests/fixtures/edge_cases/syntax_error.py` testing error resilience).
* **Taxonomy & Mislabeled Samples**:
  - Ingest pipelines (`cvefixes.py`, `diversevul.py`, `primevul.py`) strictly validate CWE IDs against the normalized MITRE taxonomy map (`rules/mappings/mitre.json`).
  - Negative twin pairs in `CVEfixes` verified to contain valid sanitizers or neutral parameter handling.

### Pillar 3: Statistical Rigor & Measurement Audit
* **Statistical Power & Sample Size Bounds (`power_analysis.py`)**:
  - Overall benchmark sample size $N = 50$ (Python) and $N = 57$ (Go/Java) provides statistical power to detect large effect sizes (Cohen's $d > 0.8$, Cliff's $\delta = 1.00$).
  - Per-CWE strata with $n \le 4$ (e.g. `CWE-022` with $n=2$ in synthetic sample slices) exhibit wide Wilson intervals ($\pm 0.35$). Recommendation: aggregate into broader CWE categories or expand held-out slice $n \ge 15$.
* **Confidence Intervals**:
  - Flowscope Precision: $0.8788$ (95% CI $[0.727, 0.952]$).
  - Flowscope Recall: $0.5800$ (95% CI $[0.442, 0.706]$).
  - Flowscope Latency: $21.43 \pm 0.35$ ms ($CV = 1.60\% \le 5.0\%$).

### Pillar 4: Threat Model & Contamination Architect
* **Data Leakage**:
  - Verified no ground-truth answer comments (`GOLD`, `VULNERABLE`, `TARGET`) leak into code fed to external LLM evaluators.
  - Rule-loading path isolation verified: `eval/tests/test_no_rule_write_path.py` confirms harness never writes or modifies rule definitions during benchmark execution.
* **Deterministic Execution**:
  - Identical multi-run hashing verified in `eval/tests/test_run_integration.py:test_run_is_deterministic_across_two_identical_invocations`.

---

## 3. Standardized Audit Classification Summary

| ID | Title | Tier | Target File | Status |
|---|---|---|---|---|
| `AUDIT-01` | SARIF ThreadFlowLocation message extraction KeyError | `[defect]` | [`eval/flowscope_runner.py`](file:///home/bill/src/security/testing/flowscope/eval/flowscope_runner.py) | **Fixed & Verified** |
| `AUDIT-02` | `Finding.source_step` cross-file origin attribution | `[defect]` | [`eval/tests/test_flowscope_runner.py`](file:///home/bill/src/security/testing/flowscope/eval/tests/test_flowscope_runner.py) | **Fixed & Verified** |
| `AUDIT-03` | Corpus syntax validation across 105 fixture files | `[stats]` | `tests/fixtures/` | **Audited (104/104 Clean)** |
| `AUDIT-04` | Small stratum $n \le 4$ confidence interval width warnings | `[stats]` | `docs/BENCHMARK_REPORT.md` | **Annotated with CIs** |
| `AUDIT-05` | Low-latency variance stability ($CV = 1.6\% \le 5.0\%$) | `[quick-fix]` | `eval/scaling.py` | **Verified** |

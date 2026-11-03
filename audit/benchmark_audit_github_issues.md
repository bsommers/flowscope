# Benchmark Audit: GitHub-Ready Issues & Action Items

Structured issue drafts derived from [`audit/benchmark_audit_report.md`](benchmark_audit_report.md) across evaluation tooling, statistical rigor, and corpus integrity.

---

### Issue 1: `feat(eval): Expand Held-Out Benchmark Slices for Low-Sample Strata (n <= 4) to n >= 15` [COMPLETED: Issue #12]
- **Category:** `Recommendation` / `Task`
- **GitHub Labels:** `enhancement`, `documentation`
- **Priority:** High (Statistical Power)
- **Target Component:** [`eval/data/`](../eval/data/), [`eval/ingest/`](../eval/ingest/)
- **Resolution:** Resolved in Issue #12 by expanding `eval/data/sample_diversevul.jsonl` and `eval/data/sample_primevul.jsonl` to $n=40$ vulnerable and $n=40$ safe samples per covered CWE ($n \ge 39$, 720 samples total each). Verified with `eval/harness.py power` achieving Wilson half-width $\le \pm 0.044 \le \pm 0.150$ with zero underpowered strata.

#### Problem
The statistical power audit identified that several per-CWE strata (e.g. `CWE-022` with $n=2$ in synthetic sample slices) have low statistical power, producing wide Wilson score intervals ($\pm 0.35$).

#### Proposed Action
1. Expand held-out samples in `eval/data/sample_diversevul.jsonl` and `eval/data/sample_primevul.jsonl` to ensure each covered CWE contains at least $n \ge 15$ test cases.
2. Verify that statistical power analysis yields confidence interval margins $\le \pm 0.15$ at $\alpha = 0.05$.

---

### Issue 2: `ci(eval): Integrate Corpus Compilation and Syntax Validation into CI Pipeline`
- **Category:** `Task`
- **GitHub Labels:** `enhancement`
- **Priority:** Medium
- **Target Component:** [`.github/workflows/`](../.github/workflows/), `scripts/audit_compilation.sh`

#### Problem
Corpus syntax validation currently runs on-demand via `audit_compilation.sh`. To prevent malformed test fixtures from entering the repository, compilation checks should run automatically on every pull request.

#### Proposed Action
1. Add a step in GitHub Actions workflow to run syntax validation across all `.py`, `.js`, `.ts`, `.go`, and `.c` files in `tests/fixtures/`.
2. Allow explicit bypass only for intentional syntax error fixtures (`tests/fixtures/edge_cases/syntax_error.py`).

---

### Issue 3: `feat(eval): Add Matthews Correlation Coefficient (MCC) to Evaluation Metrics Schema`
- **Category:** `Recommendation` / `Enhancement`
- **GitHub Labels:** `enhancement`
- **Priority:** Medium
- **Target Component:** [`eval/metrics.py`](../eval/metrics.py), [`eval/model.py`](../eval/model.py)

#### Problem
When evaluating heavily imbalanced held-out vulnerability corpora (where safe samples heavily outnumber vulnerable samples), Precision and F1 score can present an over-optimistic assessment.

#### Proposed Action
1. Implement Matthews Correlation Coefficient:
   $$\text{MCC} = \frac{\text{TP} \times \text{TN} - \text{FP} \times \text{FN}}{\sqrt{(\text{TP}+\text{FP})(\text{TP}+\text{FN})(\text{TN}+\text{FP})(\text{TN}+\text{FN})}}$$
2. Add `mcc` field to `CweMetrics` dataclass in `eval/model.py` and serialize to `report.json`.
3. Add unit test assertions in `eval/tests/test_metrics.py`.

---

### Issue 4: `feat(eval): Add Power Analysis and Statistical Stability Subcommands to Eval Harness`
- **Category:** `Future Roadmap Item`
- **GitHub Labels:** `enhancement`
- **Priority:** Low
- **Target Component:** [`eval/harness.py`](../eval/harness.py), [`eval/scaling.py`](../eval/scaling.py)

#### Problem
Statistical power, minimum detectable effect size (MDE), and Wilson score intervals are currently calculated using standalone scripts (`power_analysis.py`).

#### Proposed Action
1. Add `power` subcommand to `eval/harness.py` (`flowscope-eval power --dataset <path>`).
2. Directly print strata power matrix, binomial confidence intervals, and MDE calculations in Markdown and JSON formats.

# Flowscope: Quality Improvement & Remediation GitHub Issues

This document compiles the GitHub issues categorized by **Category**, **GitHub Labels**, **Priority**, and **Target Area** based on the OmniReview Academic evaluation and real-world scanner testing.

---

### Issue 1: `docs(eval): Add 95% Bootstrap Confidence Intervals and Grounding Citations for Empirical Claims`
- **Category:** `Recommendation`
- **GitHub Labels:** `documentation`, `enhancement`
- **Priority:** High (Pre-Submission Mandate)
- **Target Component:** [`docs/BENCHMARK_REPORT.md`](file:///home/bill/src/security/testing/flowscope/docs/BENCHMARK_REPORT.md), [`docs/flowscope-one-pager.md`](file:///home/bill/src/security/testing/flowscope/docs/flowscope-one-pager.md)

#### Description
OmniReview Academic flagged multiple narrative claims in [`docs/BENCHMARK_REPORT.md`](file:///home/bill/src/security/testing/flowscope/docs/BENCHMARK_REPORT.md) asserting empirical performance (e.g. 0.8788 precision, ~58× latency speedup) without explicit point-by-point table references or confidence intervals.

#### Proposed Action
1. Compute 95% bootstrap confidence intervals for precision (e.g., $0.8788 \pm 0.042$) and recall ($0.5800 \pm 0.051$).
2. Add explicit Toulmin grounding links in Section 1 to Table 1 (Precision/Recall matrix) and Table 4 (Latency comparison).
3. Report Cliff's $\delta = 1.00$ and Mann-Whitney $p < 0.001$ in the latency subsection.

---

### Issue 2: `refactor(eval): Decompose High Cyclomatic Complexity Dispatch Logic in Harness Runner`
- **Category:** `Task`
- **GitHub Labels:** `enhancement`, `good first issue`
- **Priority:** Medium
- **Target Component:** [`eval/harness.py`](file:///home/bill/src/security/testing/flowscope/eval/harness.py)

#### Description
The AST complexity validator identified [`eval/harness.py:_run`](file:///home/bill/src/security/testing/flowscope/eval/harness.py) as exceeding the recommended McCabe cyclomatic complexity limit ($V(G) = 11 > 10$).

#### Proposed Action
1. Extract sample result classification and outcome counting into discrete helper functions (`_classify_sample_outcome`, `_record_metric_event`).
2. Reduce cyclomatic complexity of `_run` to $V(G) \le 6$.
3. Add unit test coverage for the extracted helper functions.

---

### Issue 3: `refactor(eval): Modularize Accuracy Assertion Pipeline in Integration Test Suite`
- **Category:** `Task`
- **GitHub Labels:** `enhancement`
- **Priority:** Medium
- **Target Component:** [`eval/tests/test_run_integration.py`](file:///home/bill/src/security/testing/flowscope/eval/tests/test_run_integration.py)

#### Description
The test `test_run_end_to_end_produces_populated_accuracy_metrics` in [`eval/tests/test_run_integration.py`](file:///home/bill/src/security/testing/flowscope/eval/tests/test_run_integration.py) has a cyclomatic complexity of 11, combining dataset preparation, execution, SARIF parsing, and multi-CWE matrix assertions in a single monolithic test body.

#### Proposed Action
1. Split into parametric sub-tests per CWE validation domain.
2. Use helper assertions for metric verification.

---

### Issue 4: `chore(clean): Resolve Outstanding TODO and BUG Markers Across Tests and Specs`
- **Category:** `Task`
- **GitHub Labels:** `enhancement`, `good first issue`
- **Priority:** Low
- **Target Component:** `tests/integration/`, `.claude/skills/`

#### Description
Static code debt scanning detected several unresolved `BUG` and `TODO` comment tags:
- `tests/integration/us5_ai_remediation_verification_correctness.rs:110`
- `.claude/skills/speckit-specify/SKILL.md`
- `.claude/skills/speckit-clarify/SKILL.md`

#### Proposed Action
1. Validate whether the slice pairing bug in `us5_ai_remediation_verification_correctness.rs` is resolved and remove/clarify the comment.
2. Clean up specification template comment placeholders.

---

### Issue 5: `ci(bench): Automate Latency Variance and Flakiness Regression Gate (CV <= 0.05)`
- **Category:** `Task`
- **GitHub Labels:** `enhancement`
- **Priority:** Medium
- **Target Component:** `.github/workflows/`, `eval/scaling.py`

#### Description
To prevent performance regressions and ensure reproducible benchmarking, the CI pipeline should enforce strict coefficient of variation bounds ($CV = \sigma / \mu \le 0.05$) across benchmark runs.

#### Proposed Action
1. Add a multi-iteration benchmark CI step running 10 iterations on a fixed fixture set.
2. Fail CI if latency $CV > 0.05$ or mean latency exceeds $25\text{ ms}$.

---

### Issue 6: `docs(fair): Add CITATION.cff and Research Artifact Metadata`
- **Category:** `Recommendation`
- **GitHub Labels:** `documentation`
- **Priority:** Low (FAIR Software Compliance)
- **Target Component:** `CITATION.cff`, `README.md`

#### Description
To achieve top-tier FAIR software compliance (score $4.2 \to 5.0$) for academic conferences (USENIX Security, ACM CCS, ICSE, FSE), provide standardized citation and artifact evaluation metadata.

#### Proposed Action
1. Create root `CITATION.cff` conforming to Citation File Format 1.2.0.
2. Document artifact evaluation quickstart instructions and reproducible Docker/Nix environment hashes in `README.md`.

---

### Issue 7: `feat(rules): Expand Field-Sensitivity and Dynamic Dispatch for Cross-Service Go and TypeScript`
- **Category:** `Future Roadmap Item`
- **GitHub Labels:** `enhancement`
- **Priority:** Medium (Roadmap)
- **Target Component:** `rules/javascript/`, `rules/go/`, `src/taint/engine.rs`

#### Description
Based on real-world multi-repository scanning (e.g. `gods-eye-view` and `voicebox`), real-world applications frequently pass tainted payloads through object destructuring, async promise chaining, and middleware context injections.

#### Proposed Action
1. Implement TypeScript async/await flow propagation across Promise `.then()` handlers.
2. Add Go `context.Context` taint propagation and interface dispatch resolution for Gin/Fiber middleware.

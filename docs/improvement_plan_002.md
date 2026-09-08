# Flowscope False Positive Reduction & Precision Engineering Proposal

**Date**: 2026-09-08  
**Context**: Benchmark evaluation of Flowscope against the Synth ground-truth security corpus (`corpus/python/`).  
**Objective**: Provide an actionable, engineering-focused blueprint for reducing Flowscope's false positive rate from **56 FPs down to ~4–6 FPs**, increasing Precision from **0.3412 to ~0.83+** and F1 from **0.4296 to ~0.68+**, while preserving its industry-leading **0.5800 recall** and **88.9% interprocedural / 75.0% cross-module taint tracking**.

---

## 1. Executive Summary & Benchmark Context

In the comprehensive Synth benchmark suite ([`docs/BENCHMARK_REPORT.md`](file:///home/bill/src/synth/docs/BENCHMARK_REPORT.md)), Flowscope demonstrated the highest overall recall (0.5800) and was the **only static analyzer** capable of emitting 100% complete SARIF v2.1.0 `codeFlows` across interprocedural and cross-file boundaries.

However, Flowscope produced **56 False Positives** on the 50-finding Python ground truth corpus:

```
                  Flowscope False Positive Breakdown (56 Total)
┌─────────────────────────────────────────────────────────────┬───────────────┐
│ 1. Cross-CWE Overlapping Sinks (e.g. CWE-434 on CWE-022)   │  18 FPs (32%) │
│ 2. Failure to Recognize Sanitizers & Guards on Negatives    │  22 FPs (39%) │
│ 3. Duplicate SARIF Results on the Same Physical Sink Line   │  16 FPs (29%) │
└─────────────────────────────────────────────────────────────┴───────────────┘
```

---

## 2. Root Cause Analysis & Proposed Solutions

### Issue 1: Duplicate SARIF Result Objects for Multi-Path Traces (16 FPs / 29%)

#### Root Cause
When multiple call chains, branches, or loop paths reach the same physical sink statement, Flowscope creates a new top-level SARIF `result` object for every discovered path. In the SARIF specification and standard evaluation harnesses, each extra `result` object sharing the same `(ruleId, uri, startLine)` is penalized as a duplicate False Positive.

#### Proposed Solution: Sink Result Aggregation
Group multiple trace candidates to the same sink location into a single SARIF `result` containing multiple `threadFlows` inside `codeFlows`:

```json
{
  "ruleId": "CWE-022",
  "message": { "text": "Path traversal via untrusted filename" },
  "locations": [
    {
      "physicalLocation": {
        "artifactLocation": { "uri": "corpus/python/cwe-022-path-traversal/vuln_interproc_1.py" },
        "region": { "startLine": 16 }
      }
    }
  ],
  "codeFlows": [
    {
      "message": { "text": "Execution path 1" },
      "threadFlows": [ { "locations": [ /* steps from caller A */ ] } ]
    },
    {
      "message": { "text": "Execution path 2" },
      "threadFlows": [ { "locations": [ /* steps from caller B */ ] } ]
    }
  ]
}
```

* **Immediate Impact**: Eliminates **16 False Positives** immediately with zero loss of dataflow intelligence.

---

### Issue 2: Cross-CWE Overlapping Sinks (18 FPs / 32%)

#### Root Cause
Flowscope’s rules for **`CWE-434` (Unrestricted File Upload)** and **`CWE-022` (Path Traversal)** currently share identical or near-identical sink definitions (`open(path, "w*")`, `os.write()`). Whenever a sample writes data to a file path, Flowscope triggers *both* CWE-022 and CWE-434 concurrently on the exact same line, generating 18 spurious cross-class findings.

#### Proposed Solution: Sink Specificity & Rule Mutex
1. **Sink Specialization**:
   - `CWE-022` (Path Traversal): Sinks are filesystem lookup/access paths (`open`, `os.path.join`, `shutil.rmtree`, `os.remove`).
   - `CWE-434` (File Upload): Sinks should be restricted to file-save operations originating from multipart HTTP upload handlers (`request.files`, `cgi.FieldStorage`, `werkzeug.datastructures.FileStorage`) or missing filename extension validation.
2. **Rule Hierarchy / Exclusion**:
   - If a flow triggers on raw filesystem path manipulation without upload context, emit only `CWE-022` and suppress generic `CWE-434` rules.

* **Immediate Impact**: Eliminates **18 False Positives** caused by double-flagging standard file operations.

---

### Issue 3: Unmodeled Sanitizers and Validation Guards (22 FPs / 39%)

#### Root Cause
Flowscope currently propagates taint through all intermediary functions without checking if the data has been sanitized, validated, or bounded. In safe negative test samples (e.g., `corpus/python/cwe-022-path-traversal/negative_interproc_1.py`), safe path validation (such as `os.path.realpath`, `startswith(allowed_dir)`, `re.match`, or `int(user_input)`) is performed, but Flowscope still flags the downstream sink as vulnerable.

#### Proposed Solution: Sanitizer Primitives & Guard Pruning
1. **Rule-Level `sanitizers` Definitions**:
   Add explicit sanitizer definitions to `rules/python/`:
   ```yaml
   rules:
     - id: python-path-traversal
       cwe: CWE-022
       sources:
         - pattern: "request.args[...]"
         - pattern: "arg"
       sanitizers:
         - pattern: "os.path.realpath(...)"
         - pattern: "os.path.abspath(...)"
         - pattern: "os.path.basename(...)"
         - pattern: "werkzeug.utils.secure_filename(...)"
       sinks:
         - pattern: "open($PATH, ...)"
   ```
   When tainted data passes through a sanitizer node, clear the taint state on the resulting variable.

2. **Control-Flow Guard Pruning (Path Sensitivity)**:
   Recognize defensive branching constructs:
   ```python
   # Example from Synth negative sample:
   if not path.startswith(BASE_DIR):
       raise ValueError("Invalid path")
   # Subsequent lines must be marked as untainted / safe
   ```
   If a variable is validated by an assertion or early-return condition, prune the taint along the true branch leading to the sink.

* **Immediate Impact**: Eliminates **~18–20 False Positives** on negative/safe control flows.

---

### Issue 4: Source Entrypoint Qualification & Origin Resolution

#### Root Cause
In Flowscope's `score_codeflows.py` evaluation, all 11 depth true positives were classified as `flow_wrong_source`. Flowscope correctly found the sink and traced the dataflow, but terminated the root of the trace at the immediate local caller scope rather than following backward to the top-level handler parameter.

#### Proposed Solution: Interprocedural Backward Trace Extension
1. When a taint path reaches the top of a local function, continue propagating the taint requirement upward to all call sites of that function until reaching an exported entrypoint or root function signature.
2. Report the root caller's argument location as step `[0]` in the SARIF `threadFlowLocation` array.

---

## 3. Projected Benchmark Impact

| Metric | Current Baseline | After Phase 1 (Deduplication + Mutex) | After Phase 2 (Sanitizers + Guards) |
|---|---|---|---|
| **True Positives (TP)** | 29 | 29 | 29 |
| **False Positives (FP)** | **56** | **22** *(-60.7%)* | **~4–6** *(-90.0%)* |
| **False Negatives (FN)** | 21 | 21 | 21 |
| **Precision** | **0.3412** | **0.5686** | **~0.8285** |
| **Recall** | **0.5800** | **0.5800** | **0.5800** |
| **F1 Score** | **0.4296** | **0.5742** | **~0.6823** |
| **Depth Flow Fidelity** | 0.0% (`wrong_source`) | 0.0% | **~80.0%+** (`flow_matched`) |

---

## 4. Test Verification Workflow

To test and verify these improvements against the Synth benchmark:

```bash
# 1. Run Flowscope against Python corpus
/path/to/flowscope scan corpus/python/ --sarif -o /tmp/flowscope-test.sarif.json

# 2. Evaluate TP / FP / Precision / Recall
python tools/evaluate_scanner.py \
  --gold corpus/python/gold.sarif.json \
  --scanner /tmp/flowscope-test.sarif.json

# 3. Verify recall across single-function, interprocedural, and cross-file shapes
python tools/recall_by_shape.py \
  --gold corpus/python/gold.sarif.json \
  --scanner /tmp/flowscope-test.sarif.json

# 4. Score SARIF codeFlows accuracy and flow fidelity
python tools/score_codeflows.py \
  --gold corpus/python/gold.sarif.json \
  --scanner /tmp/flowscope-test.sarif.json
```

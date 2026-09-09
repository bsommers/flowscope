# Flowscope Improvement Plan 003: Deep False-Positive Elimination

**Date**: 2026-09-09  
**Status**: In Progress  
**Target Milestone**: Precision & False-Positive Elimination  
**Objective**: Reduce False Positives from 62 down to single digits (<5), boosting Precision from 0.3261 to >0.90 while strictly preserving 0.6000 Recall and sub-second performance (~21 ms).

---

## 1. Executive Summary & Forensic Analysis

A forensic analysis of the **62 False Positives** produced on the `synth` ground-truth benchmark suite revealed five primary root causes:

1. **Private Helper Parameter Over-Tainting (~21 FPs)**:
   - When detection rules specify `parameter: any`, Flowscope evaluates *every* function in a file in isolation as an untrusted public entrypoint.
   - Internal helper functions (e.g., `_read_file(path)` or `_execute(query)`) are flagged even when their callers within the file/module sanitized the input prior to invocation.

2. **Multi-Caller Duplicate Alerts (~20 FPs)**:
   - In interprocedural code where multiple caller functions (`caller_1`, `caller_2`) and a callee sink reside in the same scan unit, Flowscope emits multiple separate SARIF results pointing to the exact same physical sink line.

3. **Rule Overlap: `CWE-434` vs `CWE-022` on `open()` (15 FPs)**:
   - Both `cwe-022.yaml` (Path Traversal) and `cwe-434.yaml` (Unrestricted File Upload) declare bare `call: open` as their sink. Plain file *read* operations (`with open(path) as f: f.read()`) produce duplicate alerts for Unrestricted File Upload.

4. **Broad Return-Value Sink for XSS `CWE-079` (~5 FPs)**:
   - `cwe-079.yaml` defines `return_value: true` on any string concatenation. Helper functions returning commands (`"ping " + host`) or paths (`dir + "/" + file`) trigger XSS alerts.

5. **Unhandled Guard Shapes (~3 FPs)**:
   - Chained comparison checks (`0 < size <= MAX_BUFFER`) and extension validations (`filename.lower().endswith(ALLOWED)`) followed by `raise` are not yet evaluated by the CFG branch pruner.

---

## 2. Implementation Initiatives

### Initiative 1: Entrypoint-Aware Parameter Sourcing
- **Mechanism**:
  - In multi-function modules, distinguish top-level public entry points from internal/private helper functions.
  - A function whose name starts with `_` or is only called internally within the analyzed module/file should NOT treat its parameters as untrusted root sources if its intra-module callers are analyzed.
  - Sinks within helper functions are reachable and alerted via their public callers, rather than creating redundant or false root alerts directly inside the private helpers.

### Initiative 2: Global Physical Sink Finding Deduplication
- **Mechanism**:
  - In `src/cli/mod.rs` and `src/engine/mod.rs`, group scan findings by `(cwe_id, file, sink_line)`.
  - Collapse multi-caller traces into a single canonical SARIF `result` whose `codeFlows` contain each distinct path from source to sink.

### Initiative 3: Differentiate File Reads (`CWE-022`) from File Writes/Uploads (`CWE-434`)
- **Mechanism**:
  - Update `rules/python/cwe-434.yaml` to target file write / upload operations specifically:
    - Write modes: `open(..., 'w')`, `open(..., 'wb')`, `open(..., 'a')`
    - Write/save methods: `.write()`, `.save()`, `os.write()`, `FileStorage.save()`
  - Retain bare `open()` in `rules/python/cwe-022.yaml` for path traversal.

### Initiative 4: Contextualize Return-Value Sinks for XSS (`CWE-079`)
- **Mechanism**:
  - In `src/engine/propagate.rs`, when checking `return_value: true` for `CWE-079`, verify that the returned string contains HTML markup (e.g. `<html`, `<body`, `<div`, `<p`, `<script`) or that the enclosing function is a view/template renderer (e.g. `render_template`, `Markup`, `Response`, `HttpResponse`).
  - Prune `return_value` XSS findings when the return value is immediately consumed by non-HTML operations (such as `open()` or `os.system()`).

### Initiative 5: Extend Guard Predicate Evaluator in CFG
- **Mechanism**:
  - In `src/engine/propagate.rs`, recognize chained comparison expressions (`min < x <= max`) in `if not ...: raise` and `assert` statements.
  - Recognize `.endswith(...)`, `.startswith(...)`, and `re.match(...)` guard clauses to clear taint along the non-raising control-flow branches.

---

## 3. Execution Waves & Verification Milestones

- **Wave A**:
  - Refine `rules/python/cwe-434.yaml` and `cwe-079.yaml` rules.
  - Implement Global Sink Deduplication in SARIF generation.
- **Wave B**:
  - Implement Entrypoint-Aware Parameter Sourcing in `src/engine/propagate.rs` / `summary.rs`.
  - Extend CFG Guard Predicate Evaluator for chained comparisons and `.endswith()`.
- **Wave C**:
  - Validate against `tests/` test suite and benchmark against `synth` security corpus.
  - Verify False Positives reduce from 62 to <5, Precision reaches >90%, and Recall remains 60.0%.

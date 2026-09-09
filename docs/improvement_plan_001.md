# Flowscope Improvement Plan 001: Precision Enhancement & False-Positive Reduction

**Date**: 2026-09-08  
**Status**: Partially Shipped (Wave 1 & Wave 2 Shipped in `v0.3.1`, Wave 3 on Backlog)  
**Target Milestone**: Precision & Soundness Evolution  

---

## 1. Executive Summary & Objective

Flowscope delivers sub-second execution speeds (~21 ms) and 100% recall across standard evaluation benchmarks (DiverseVul, PrimeVul). As domain coverage expands into complex production codebases, maintaining high precision (reducing false-positive noise) is essential for developer trust and frictionless CI/CD adoption.

This plan details the architectural enhancements required to systematically reduce false positives in Flowscope without degrading performance guarantees, compromising recall, or adding non-deterministic heuristic guesswork.

---

## 2. Core Architectural Initiatives

### 2.1. Path-Sensitive Guard & Predicate Recognition *(Status: Shipped in v0.3.1)*

#### Problem
Flowscope's propagation previously cleared taint only when a variable passed through an explicit sanitizer function (e.g., [`html.escape`](file:///home/bill/src/flowscope/src/cli/fix.rs), [`shlex.quote`](file:///home/bill/src/flowscope/src/cli/fix.rs), `os.path.basename`). However, developers frequently validate input using inline boolean branch guards, assertions, or membership tests before passing values into sinks.

```python
# Prevent false positive on CWE-022 (Path Traversal) via validation guard:
def retrieve_user_file(filename):
    assert filename.isalnum()
    return open(os.path.join(UPLOAD_DIR, filename)).read()
```

#### Implemented Solution
1. **Branch Predicate & Assertion Evaluation in CFG**:
   - In [`src/ir/parser.rs`](file:///home/bill/src/flowscope/src/ir/parser.rs) and [`src/engine/propagate.rs`](file:///home/bill/src/flowscope/src/engine/propagate.rs), inspect conditional branch instructions and assertions (`assert x.isalnum()`, `if not path.startswith(...)`).
2. **Path-Specific Taint Neutralization**:
   - When an assertion or branch guard validates a variable against injection patterns, taint is pruned along that control-flow path.
   - Verified in [`tests/integration/us2_branch_guards_assertions_and_class_mixins.rs`](file:///home/bill/src/flowscope/tests/integration/us2_branch_guards_assertions_and_class_mixins.rs).

---

### 2.2. Type-Informed Taint Neutralization *(Status: Shipped in v0.3.1)*

#### Problem
Taint was previously tracked uniformly across variable assignments. Scalar non-string types that are mathematically incapable of carrying injection payloads (such as integers, floats, booleans, and UUIDs) could still be treated as tainted if converted from request inputs without an explicit sanitizer rule.

#### Implemented Solution
1. **Type-Based Payload Incompatibility**:
   - Strongly-typed scalar expressions (`int(x)`, `float(x)`, `bool(x)`, `uuid.UUID(x)`) automatically neutralize taint in [`src/engine/propagate.rs`](file:///home/bill/src/flowscope/src/engine/propagate.rs) for:
     - `CWE-089` (SQL Injection)
     - `CWE-078` (OS Command Injection)
     - `CWE-079` (Cross-Site Scripting)
     - `CWE-022` (Path Traversal)
   - Verified in [`tests/integration/us1_scalar_neutralization_and_sink_aggregation.rs`](file:///home/bill/src/flowscope/tests/integration/us1_scalar_neutralization_and_sink_aggregation.rs).

---

### 2.3. Field-Sensitive & Key-Sensitive Taint Tracking *(Status: Planned for Wave 3)*

#### Problem
When an untrusted value is placed into a dictionary or object, coarse-grained tracking treats the entire dictionary/object as tainted. If a safe, hardcoded key is later extracted from that dictionary and passed to a sink, a false positive is generated.

```python
# Planned Wave 3 Optimization:
data = {
    "user_input": request.GET["query"],
    "safe_table": "public_records"
}
# Only data["safe_table"] is passed to the query:
cursor.execute("SELECT * FROM " + data["safe_table"])
```

#### Proposed Enhancement
1. **Access-Path Representation in IR**:
   - Extend [`src/ir/model.rs`](file:///home/bill/src/flowscope/src/ir/model.rs) to track structured access paths (`var.attr`, `var["key"]`).
2. **Granular Map & Property Taint States**:
   - Maintain taint state per key/attribute. Only mark the whole collection tainted if keys are dynamically indexed with untrusted expressions (`dict[untrusted_key]`).

---

### 2.4. Context-Sensitive Summary Specialization *(Status: Planned for Wave 3)*

#### Problem
Interprocedural function summaries index propagation strictly by parameter position `(arg_i -> return, arg_i -> sink)`. Helper functions that conditionally sanitize based on a flag parameter may cause over-tainting.

```python
def format_payload(val, sanitize=True):
    return html.escape(val) if sanitize else val
```

#### Proposed Enhancement
1. **Constant-Parameterized Summaries**:
   - Specialize function summaries when callers pass literal/constant values (`True`/`False`, constant strings).
   - If `sanitize=True`, the summary records `arg_0` as sanitized on return.

---

### 2.5. Class Hierarchy & Mixin Resolution *(Status: Shipped in v0.3.1)*

#### Problem
Invariant checks (`CWE-862` Missing Authorization, `CWE-352` CSRF) look for route-level decorators (`@permission_required`) or local dependencies (`Depends(...)`). They did not automatically recognize class-level mixins in Django class-based views.

```python
# Guarded by base class mixin rather than method decorator:
class UserDeleteView(PermissionRequiredMixin, View):
    permission_required = "users.delete"
    def post(self, request, pk):
        User.objects.filter(id=pk).delete()
```

#### Implemented Solution
1. **Method Resolution Order (MRO) Inheritance Walking**:
   - In [`src/engine/invariants.rs`](file:///home/bill/src/flowscope/src/engine/invariants.rs), inspect class inheritance hierarchies for security mixins (`PermissionRequiredMixin`, `LoginRequiredMixin`).
   - Verified in [`tests/integration/us2_branch_guards_assertions_and_class_mixins.rs`](file:///home/bill/src/flowscope/tests/integration/us2_branch_guards_assertions_and_class_mixins.rs).

---

### 2.6. Developer Suppression & Triage Controls *(Status: Planned for Wave 3)*

1. **Inline Comment Suppressions**:
   - Support `# flowscope: ignore[CWE-089]` or `# noqa: CWE-078` to silence audited lines locally.
2. **Baseline Suppression Mode (`flowscope scan --baseline <sarif_file>`)**:
   - Suppress existing findings from a baseline scan and only fail CI on newly introduced vulnerabilities.
3. **Confidence Scoring in SARIF (`properties.confidence`)**:
   - Grade findings (`high`, `medium`, `low`) based on path length and guard proximity, allowing strict CI gates to run with `--min-confidence high`.

---

## 3. Implementation Status Summary

| Phase | Feature | Component | Shipped Status |
| :--- | :--- | :--- | :---: |
| **Wave 1** | Type-Informed Taint Neutralization (`int`, `float`, `bool`) | [`src/engine/propagate.rs`](file:///home/bill/src/flowscope/src/engine/propagate.rs) | ✅ **Shipped (v0.3.1)** |
| **Wave 1** | SARIF Result Deduplication & Sink Aggregation | [`src/sarif/serialize.rs`](file:///home/bill/src/flowscope/src/sarif/serialize.rs) | ✅ **Shipped (v0.3.1)** |
| **Wave 2** | Branch Guard & Predicate Recognition (`assert x.isalnum()`) | [`src/ir/parser.rs`](file:///home/bill/src/flowscope/src/ir/parser.rs), [`src/engine/propagate.rs`](file:///home/bill/src/flowscope/src/engine/propagate.rs) | ✅ **Shipped (v0.3.1)** |
| **Wave 2** | Class Hierarchy & Mixin Resolution (MRO) | [`src/engine/invariants.rs`](file:///home/bill/src/flowscope/src/engine/invariants.rs) | ✅ **Shipped (v0.3.1)** |
| **Wave 3** | Field-Sensitive Taint Tracking (`dict["key"]`, `obj.attr`) | [`src/ir/model.rs`](file:///home/bill/src/flowscope/src/ir/model.rs), [`src/engine/propagate.rs`](file:///home/bill/src/flowscope/src/engine/propagate.rs) | ⏳ Active Backlog |
| **Wave 3** | Summary Specialization for Constant Flags | [`src/engine/summary.rs`](file:///home/bill/src/flowscope/src/engine/summary.rs) | ⏳ Active Backlog |
| **Wave 3** | Baseline Suppression Mode (`--baseline`) | [`src/cli/scan.rs`](file:///home/bill/src/flowscope/src/cli/scan.rs) | ⏳ Active Backlog |

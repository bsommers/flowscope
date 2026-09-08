# Flowscope Improvement Plan 001: Precision Enhancement & False-Positive Reduction

**Date**: 2026-09-08  
**Status**: Approved Architecture & Design Proposal  
**Target Milestone**: Precision & Soundness Evolution  

---

## 1. Executive Summary & Objective

Flowscope delivers sub-second execution speeds (~21 ms) and 100% recall across standard evaluation benchmarks (DiverseVul, PrimeVul). As domain coverage expands into complex production codebases, maintaining high precision (reducing false-positive noise) is essential for developer trust and frictionless CI/CD adoption.

This plan details the architectural enhancements required to systematically reduce false positives in Flowscope without degrading performance guarantees, compromising recall, or adding non-deterministic heuristic guesswork.

---

## 2. Core Architectural Initiatives

### 2.1. Path-Sensitive Guard & Predicate Recognition

#### Problem
Flowscope's propagation currently clears taint when a variable passes through an explicit sanitizer function (e.g., [`html.escape`](file:///home/bill/src/flowscope/src/cli/fix.rs), [`shlex.quote`](file:///home/bill/src/flowscope/src/cli/fix.rs), [`os.path.basename`](file:///home/bill/src/rules/mod.rs)). However, developers frequently validate input using inline boolean branch guards, assertions, or membership tests before passing values into sinks.

```python
# Currently flagged as CWE-022 (Path Traversal) despite validation:
def retrieve_user_file(filename):
    if not filename.isalnum() or ".." in filename:
        raise ValueError("Invalid filename")
    return open(os.path.join(UPLOAD_DIR, filename)).read()
```

#### Proposed Enhancement
1. **Branch Predicate Evaluation in CFG**:
   - In [`src/ir/cfg.rs`](file:///home/bill/src/flowscope/src/ir/cfg.rs) and [`src/engine/propagate.rs`](file:///home/bill/src/flowscope/src/engine/propagate.rs), inspect conditional branch instructions (`Branch::If`, `Assert`).
   - Identify guard conditions that restrict string values (e.g., `.isalnum()`, `.isdigit()`, `.startswith(...)`, `in ALLOWED_SET`, `re.match(...)`).
2. **Path-Specific Taint Killing**:
   - On the true branch following an allowlist assertion/check (or the false branch following a rejection check), mark the checked variable as sanitized for relevant CWE classes.

---

### 2.2. Type-Informed Taint Neutralization

#### Problem
Taint is tracked uniformly across variable assignments. Scalar non-string types that are mathematically incapable of carrying injection payloads (such as integers, floats, booleans, and UUIDs) may still be treated as tainted if converted from request inputs without an explicit sanitizer rule.

#### Proposed Enhancement
1. **Type-Based Payload Incompatibility Matrix**:
   - Non-string types (`int`, `float`, `bool`, `uuid.UUID`) automatically neutralize taint for:
     - `CWE-089` (SQL Injection)
     - `CWE-078` (OS Command Injection)
     - `CWE-079` (Cross-Site Scripting)
     - `CWE-022` (Path Traversal)
2. **Typed Framework Model Integration**:
   - Strongly-typed request schemas (such as FastAPI Pydantic models with `id: int` or `status: Literal["open", "closed"]`) automatically mark parsed attributes as untainted upon extraction.

---

### 2.3. Field-Sensitive & Key-Sensitive Taint Tracking

#### Problem
When an untrusted value is placed into a dictionary or object, coarse-grained tracking treats the entire dictionary/object as tainted. If a safe, hardcoded key is later extracted from that dictionary and passed to a sink, a false positive is generated.

```python
# False Positive Scenario:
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

### 2.4. Context-Sensitive Summary Specialization

#### Problem
Interprocedural function summaries in [`src/engine/summary.rs`](file:///home/bill/src/flowscope/src/engine/summary.rs) index propagation strictly by parameter position `(arg_i -> return, arg_i -> sink)`. Helper functions that conditionally sanitize based on a flag parameter may cause over-tainting.

```python
def format_payload(val, sanitize=True):
    return html.escape(val) if sanitize else val
```

#### Proposed Enhancement
1. **Constant-Parameterized Summaries**:
   - Specialize function summaries when callers pass literal/constant values (`True`/`False`, constant strings).
   - If `sanitize=True`, the summary records `arg_0` as sanitized on return.

---

### 2.5. Class Hierarchy & Global Middleware Modeling (Invariants)

#### Problem
Invariant checks (`CWE-862` Missing Authorization, `CWE-352` CSRF) look for route-level decorators (`@permission_required`) or local dependencies (`Depends(...)`). They do not automatically recognize class-level mixins or global middleware.

```python
# False Positive: Guarded by base class mixin rather than method decorator
class UserDeleteView(PermissionRequiredMixin, View):
    permission_required = "users.delete"
    def post(self, request, pk):
        User.objects.filter(id=pk).delete()
```

#### Proposed Enhancement
1. **Method Resolution Order (MRO) Walking**:
   - In [`src/engine/invariants.rs`](file:///home/bill/src/flowscope/src/engine/invariants.rs), inspect class inheritance hierarchies for security mixins (`PermissionRequiredMixin`, `LoginRequiredMixin`).
2. **Global Framework Configuration Scanners**:
   - Recognize global middleware stacks (`CsrfViewMiddleware`, `AuthenticationMiddleware`) and router-level dependencies (`APIRouter(dependencies=[...])`).

---

### 2.6. Developer Suppression & Triage Controls

To give engineering teams immediate ergonomics for handling legacy patterns and intentional exceptions:

1. **Inline Comment Suppressions**:
   - Support `# flowscope: ignore[CWE-089]` or `# noqa: CWE-078` to silence audited lines locally.
2. **Baseline Suppression Mode (`flowscope scan --baseline <sarif_file>`)**:
   - Suppress existing findings from a baseline scan and only fail CI on newly introduced vulnerabilities.
3. **Confidence Scoring in SARIF (`properties.confidence`)**:
   - Grade findings (`high`, `medium`, `low`) based on path length and guard proximity, allowing strict CI gates to run with `--min-confidence high`.

---

## 3. Prioritized Implementation Roadmap

| Priority | Feature | Component | Expected Impact |
| :--- | :--- | :--- | :--- |
| **P1** | Type-Informed Taint Neutralization (`int`, `float`, `bool`) | [`src/engine/propagate.rs`](file:///home/bill/src/flowscope/src/engine/propagate.rs) | Eliminates numeric/scalar false positives across SQLi & XSS |
| **P1** | Inline Comment Suppressions (`# flowscope: ignore`) | [`src/ir/parser.rs`](file:///home/bill/src/flowscope/src/ir/parser.rs) | Immediate developer control for audited code |
| **P2** | Branch Guard & Predicate Recognition (`.isalnum()`, `in`, `assert`) | [`src/ir/cfg.rs`](file:///home/bill/src/flowscope/src/ir/cfg.rs) | Eliminates Path Traversal (`CWE-022`) & Command Injection false positives |
| **P2** | Class Hierarchy & Mixin Resolution (MRO) | [`src/engine/invariants.rs`](file:///home/bill/src/flowscope/src/engine/invariants.rs) | Eliminates Missing Auth (`CWE-862`) false positives in Django class views |
| **P3** | Field-Sensitive Taint Tracking (`dict["key"]`, `obj.attr`) | [`src/ir/model.rs`](file:///home/bill/src/flowscope/src/ir/model.rs), [`src/engine/propagate.rs`](file:///home/bill/src/flowscope/src/engine/propagate.rs) | Eliminates container over-tainting in dictionary payloads |
| **P3** | Summary Specialization for Constant Flags | [`src/engine/summary.rs`](file:///home/bill/src/flowscope/src/engine/summary.rs) | Eliminates multi-mode helper function over-tainting |


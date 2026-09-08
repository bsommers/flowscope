# Phase 0 Research: Web Framework Models & Guard Invariants (Spec 011)

Resolves technical questions for `specs/011-framework-models-and-guard-invariants` prior to planning and implementation.

---

## 1. How to Model "Missing Authorization" (CWE-862) Without False Positives

**Problem**: Not every function in a Python program requires authorization. Flagging every function that deletes or writes data would cause massive false-positive floods on CLI scripts, internal helpers, or batch jobs.

**Decision**:
1. **Entrypoint Conditioning**: Invariant checks only evaluate functions recognized as **public route handlers** (decorated with `@app.get`, `@router.post`, Django `views`, etc.).
2. **Sensitive Action Triggers**: Actions triggering authorization checks are declared in an invariant rule set (e.g. database `.delete()`, `.save()`, user management, file deletion).
3. **Guard Predicates**: A sensitive action is considered protected if:
   - The route handler has an authorization decorator (`@login_required`, `@permission_required`, `@staff_member_required`).
   - The route handler defines a security dependency in FastAPI (`dependencies=[Depends(...)]`).
   - The Control-Flow Graph shows a dominance relationship with an authorization check (e.g. `if not user.has_perm(...): raise PermissionDenied`).

---

## 2. FastAPI & Django Route and Parameter Extraction

**FastAPI**:
- AST Parser in `src/ir/parser.rs` inspects decorators matching `@(app|router)\.(get|post|put|delete|patch|api_route)`.
- Function parameters with default values of type `Query(...)`, `Path(...)`, `Body(...)`, `Header(...)`, `Form(...)` are registered as taint sources.

**Django**:
- Functions receiving a `request` parameter in modules matching `views.py` or views mapped in `urls.py`.
- Member accesses on `request.POST`, `request.GET`, `request.FILES`, `request.COOKIES` are registered as taint sources.

---

## 3. Extending RuleSet and IR

**Kind Extension in `src/rules/model.rs`**:
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Source,
    Propagator,
    Sanitizer,
    Sink,
    Invariant,
}
```

**Guard Specification**:
```rust
#[derive(Debug, Clone, Deserialize)]
pub struct InvariantRule {
    pub cwe_id: String,
    pub target_action: Pattern,
    pub required_guards: Vec<GuardPattern>,
    pub description: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum GuardPattern {
    Decorator { decorator: String },
    Dependency { dependency: String },
    CallCheck { call: String },
}
```

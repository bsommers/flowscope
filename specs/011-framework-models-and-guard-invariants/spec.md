# Feature Specification: Web Framework Models & Authorization Guard Invariants (Phase 6)

**Feature Branch**: `011-framework-models-and-guard-invariants`

**Created**: 2026-09-07

**Status**: Draft — Planned

**Input**: User roadmap directive to address (1) non-taint business-logic / missing-check vulnerabilities (Missing Authorization `CWE-862`, Missing Authentication `CWE-287`/`CWE-306`) and (2) ecosystem breadth covering production Python web frameworks (FastAPI, Django, Flask).

---

## 1. Scope & Motivation

Flowscope's core taint engine tracks untrusted data flowing from sources to sinks. However, in modern web applications:
1. **Framework-Specific Sources & Sinks**: User input enters via web framework abstractions (e.g. FastAPI `Query`, `Body`, `Request.json()`; Django `request.POST`, `request.GET`, `request.FILES`), and sinks occur in ORM methods (e.g. Django `raw()`, `extra()`, `RawSQL()`).
2. **Missing Authorization / Guard Invariants**: Sensitive actions (e.g. database mutations, user deletion, file operations) executed in web handlers must be guarded by authentication/authorization checks (e.g. `@login_required`, `@permission_required`, `@router.get(..., dependencies=[Depends(auth)])`).

This feature introduces **Framework Model Specifications** for FastAPI, Django, and Flask, coupled with a **Control-Dependence Invariant Checker** to detect sensitive actions missing required guard predicates (`CWE-862`, `CWE-287`).

---

## 2. User Scenarios & Testing

### User Story 1 - Detect Taint Originating from Web Framework Request Objects (Priority: P1)
A security engineer scans a FastAPI or Django application where user input is retrieved via framework objects (`request.POST.get("cmd")` or FastAPI parameter injection `def handler(cmd: str = Body(...)):`) and passed to an execution sink (`os.system(cmd)` or `raw_sql(cmd)`).

**Acceptance Scenarios**:
1. **Given** a FastAPI endpoint with parameters tagged with `Body()`, `Query()`, or `Path()`, **When** the parameter flows to a command injection sink, **Then** Flowscope reports a `CWE-078` finding with code flow originating at the parameter.
2. **Given** a Django view accessing `request.POST["data"]`, **When** `data` flows to `django.db.connection.cursor().execute(...)`, **Then** Flowscope reports a `CWE-089` SQL injection finding.

---

### User Story 2 - Detect Missing Authorization on Sensitive Web Handlers (Priority: P1)
A security engineer scans web endpoints that perform sensitive operations (e.g., deleting records, modifying permissions) and wants alerts when an endpoint lacks authorization decorators or validation guards (`CWE-862`).

**Acceptance Scenarios**:
1. **Given** a Django view calling `User.objects.filter(id=user_id).delete()` with no `@login_required` or `@permission_required` decorator and no `user.has_perm()` guard, **When** the scan runs, **Then** Flowscope reports a `CWE-862` (Missing Authorization) finding.
2. **Given** a Django view with `@permission_required("auth.delete_user")`, **When** the scan runs, **Then** no finding is emitted.

---

### User Story 3 - Recognize Framework Sanitizers & Dependency Guards (Priority: P2)
A security engineer wants FastAPI dependency injection guards (`Depends(get_current_active_user)`) and framework-level sanitizers (`escape()`, Django `slugify()`) recognized without false positives.

**Acceptance Scenarios**:
1. **Given** a FastAPI route with `dependencies=[Depends(require_admin)]`, **When** scanning for `CWE-862`, **Then** Flowscope recognizes the dependency guard and suppresses the alert.
2. **Given** tainted input passed through `django.utils.html.escape()`, **When** rendered to output, **Then** Flowscope suppresses the `CWE-079` finding.

---

## 3. Requirements

### Functional Requirements
- **FR-001**: System MUST provide declarative framework rules for FastAPI, Django, and Flask identifying framework-specific sources, sanitizers, and sinks.
- **FR-002**: System MUST parse route decorators (`@app.get`, `@router.post`, `@app.route`, Django `path()` / `re_path()`) to identify publicly-accessible entrypoints.
- **FR-003**: System MUST implement invariant guard checking: evaluating whether sensitive sink operations are control-dependent on authorized guard predicates or decorators (`CWE-862`, `CWE-287`).
- **FR-004**: System MUST emit standard SARIF v2.1.0 findings with `ruleId` set to `CWE-862` or `CWE-287` and `result.taxa` referencing CAPEC and ATT&CK (e.g. `T1078` Valid Accounts, `T1068` Exploitation for Privilege Escalation).
- **FR-005**: The guard check engine MUST execute within the existing function-summary budget without increasing scan latency by more than 15%.

---

## 4. Success Criteria

- **SC-001**: 100% detection of framework-specific taint flows across synthetic and real-world Django/FastAPI test fixtures.
- **SC-002**: 0 false positives on properly decorated or permission-checked endpoints.
- **SC-003**: Execution latency across a 100-route application remains under 50 ms.

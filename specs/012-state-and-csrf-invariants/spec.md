# Feature Specification: State & CSRF Invariants (Phase 7 Track A)

**Feature Branch**: `012-state-and-csrf-invariants`

**Created**: 2026-09-08

**Status**: Draft — Planned

**Input**: User roadmap directive to implement Phase 7 Track A: State and policy invariants for Cross-Site Request Forgery (CWE-352) and Hardcoded Credentials/Secrets (CWE-798).

---

## 1. Scope & Motivation

Flowscope's invariant engine detects missing security controls and structural flaws in applications. While Phase 6 introduced authorization guard invariants (`CWE-862`, `CWE-287`), modern web applications also suffer from:
1. **CSRF Omissions (`CWE-352`)**: Mutating endpoints (`POST`, `PUT`, `DELETE`, `PATCH`) that bypass CSRF protection (e.g. via Django `@csrf_exempt`) without adequate token or authentication guards.
2. **Hardcoded Secrets & Credentials (`CWE-798`)**: In-source secret keys, database passwords, and API tokens embedded as string literals rather than loaded from environment variables or secret managers.

This feature expands declarative invariant checking to detect `CWE-352` and `CWE-798` across Python web applications.

---

## 2. User Scenarios & Testing

### User Story 1 - Detect Unguarded CSRF Exemptions on Mutating Endpoints (Priority: P1)
A security engineer scans a Django or Flask application where a state-mutating endpoint (`@csrf_exempt` on a `POST` view) lacks authorization guards (`@login_required`, `@permission_required`, `has_perm`, or token dependencies).

**Acceptance Scenarios**:
1. **Given** a Django view with `@csrf_exempt` handling `POST` requests and performing sensitive updates/deletions with no authorization guard, **When** Flowscope scans the file, **Then** a `CWE-352` finding is reported.
2. **Given** a Django view with `@csrf_exempt` that is also guarded with `@permission_required("auth.change_user")`, **When** Flowscope scans the file, **Then** no `CWE-352` finding is reported.

---

### User Story 2 - Detect Hardcoded Secrets and Inline Credentials (Priority: P1)
A security engineer scans configuration files and code modules to identify hardcoded passwords, JWT secrets, and API keys.

**Acceptance Scenarios**:
1. **Given** a file assigning `SECRET_KEY = "super-secret-jwt-key-12345"` or passing `connect(password="dbpass123")`, **When** Flowscope scans the file, **Then** a `CWE-798` finding is emitted identifying the line of the hardcoded credential.
2. **Given** a file assigning `SECRET_KEY = os.environ.get("SECRET_KEY")` or `PASSWORD = ""`, **When** Flowscope scans the file, **Then** no finding is emitted.

---

## 3. Requirements

### Functional Requirements
- **FR-001**: System MUST provide declarative invariant rule definitions in `rules/invariants/cwe-352.yaml` and `rules/invariants/cwe-798.yaml`.
- **FR-002**: System MUST add MITRE CAPEC and ATT&CK mappings for `CWE-352` (CAPEC-62 $\rightarrow$ T1204/T1189) and `CWE-798` (CAPEC-191/CAPEC-70 $\rightarrow$ T1552/T1078) in `rules/mappings/mitre.json`.
- **FR-003**: Invariant engine MUST check for `@csrf_exempt` decorators on mutating route handlers without required authorization guards (`CWE-352`).
- **FR-004**: Invariant engine MUST detect non-trivial string literal assignments to secret variables and credential parameters (`CWE-798`).
- **FR-005**: System MUST emit standard SARIF v2.1.0 records with rule IDs and taxonomy taxa.

---

## 4. Success Criteria

- **SC-001**: 100% detection rate on unguarded `@csrf_exempt` and hardcoded credential fixtures.
- **SC-002**: 0 false positives on properly guarded exemptions and environment-derived credentials.
- **SC-003**: Zero clippy warnings, clean formatting, and 100% test pass rate across the full test suite.

# Spec 019: Production Framework Model Packs Expansion (SQLAlchemy 2.0, Flask, Unsafe Deserialization & Cryptographic Invariants)

**Version**: 1.0.0  
**Status**: Approved  
**Author**: Flowscope Core Architecture Team  
**Date**: 2026-09-09  

---

## 1. Objectives & User Stories

### User Story 1: SQLAlchemy 2.0 ORM & Core Injection Detection (FR-019-01)
As a Python backend developer or security engineer, I want Flowscope to detect SQL injection vulnerabilities (`CWE-089`) in SQLAlchemy 2.0 raw query constructs (`session.execute(text(...))`, `connection.execute(text(...))`, `engine.execute(...)`, `select().where(text(...))`), while correctly recognizing parameterized query arguments and `bindparam()` sanitizers as safe.

### User Story 2: Flask Web Ecosystem Sourcing & Injection Sinks (FR-019-02)
As a security auditor scanning Flask web applications, I want Flowscope to track untrusted inputs from `request.args`, `request.form`, `request.values`, `request.get_json()`, `request.cookies`, `request.headers`, and `request.data`, detecting Server-Side Template Injection (`render_template_string` / `CWE-094`), Open Redirect (`redirect` / `CWE-601`), and Path Traversal (`send_file` / `CWE-022`), while respecting `werkzeug.utils.secure_filename` and `markupsafe.escape` sanitizers.

### User Story 3: Unsafe Deserialization Expansion (FR-019-03)
As a DevSecOps engineer, I want Flowscope to flag arbitrary code execution risks from untrusted deserialization (`CWE-502`) across PyYAML (`yaml.load`), `pickle.load(s)`, `shelve.open`, `marshal.loads`, and `jsonpickle.decode`, while exempting `yaml.safe_load` and HMAC-verified payloads.

### User Story 4: Cryptographic Weakness Invariant Enforcement (FR-019-04)
As a security compliance officer, I want Flowscope to enforce structural cryptographic policies (`CWE-327`) against broken hashing and cipher algorithms (`hashlib.md5()`, `hashlib.sha1()`, `Crypto.Cipher.DES`, `Crypto.Cipher.ARC4`), with intelligent exemption when `usedforsecurity=False` is explicitly supplied.

---

## 2. Functional Requirements

- **FR-019-01 (SQLAlchemy 2.0 Pack)**: Model `sqlalchemy.text`, `session.execute`, `conn.execute`, `engine.execute`, `.where(text(...))` as `CWE-089` sinks, and `bindparam` as a sanitizer in `rules/python/sqlalchemy.yaml`.
- **FR-019-02 (Flask Ecosystem Pack)**: Model `request.args/form/values/get_json/cookies/headers/data` as sources for `CWE-089`, `CWE-078`, `CWE-079`, `CWE-022`, `CWE-094`, `CWE-502`, `CWE-918`, and `CWE-601`; model `render_template_string` (`CWE-094`), `redirect` (`CWE-601`), `send_file` (`CWE-022`) as sinks; model `secure_filename` and `markupsafe.escape` as sanitizers in `rules/python/flask.yaml`.
- **FR-019-03 (Deserialization Expansion)**: Expand `rules/python/cwe-502.yaml` with sinks for `yaml.load`, `shelve.open`, `marshal.loads`, `jsonpickle.decode`, and `pickle.load`.
- **FR-019-04 (Cryptographic Invariant Rule)**: Add `rules/invariants/cwe-327.yaml` targeting `hashlib.md5`, `hashlib.sha1`, and legacy ciphers.
- **FR-019-05 (Invariant Engine Exemption Check)**: Enhance `src/engine/invariants.rs` to evaluate file-wide call invariants and suppress `CWE-327` when `usedforsecurity=False` is passed.
- **FR-019-06 (MITRE ATT&CK & CAPEC Taxonomy Alignment)**: Map `CWE-601` (Open Redirect / CAPEC-383 / T1204) and `CWE-327` (Broken Crypto / CAPEC-459 / T1557) in `rules/mappings/mitre.json` and register names in `src/report/mod.rs`.

---

## 3. Success Criteria & Verification

1. `flowscope model validate rules/python/sqlalchemy.yaml rules/python/flask.yaml rules/invariants/cwe-327.yaml` succeeds with 0 errors.
2. `flowscope model list` displays SQLAlchemy, Flask, CWE-502, and CWE-327 rules.
3. 100% pass rate on integration test suites (`us1_sqlalchemy_taint_detection.rs`, `us2_flask_taint_detection.rs`, `us3_deserialization_expansion.rs`, `us4_weak_cryptography_invariants.rs`).
4. 0 compiler warnings, 0 clippy warnings (`cargo clippy --all-targets -- -D warnings`), and clean formatting (`cargo fmt --check`).

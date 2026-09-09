# Flowscope Strategic Roadmap Options

**Date**: 2026-09-08  
**Current Release**: `v0.3.3`  
**Status**: Saved Strategic Options  

---

## 📌 Candidate Strategic Directions

### Option 1: Precision Engine Wave 3 [COMPLETED in v0.3.3]
*Focus: Pushing False Positives down via field-sensitivity, baseline SARIF suppression, and inline comment ignores.*
- **[COMPLETED] Field-Sensitive & Key-Sensitive Taint Tracking**:
  - Model granular dictionary keys and subscript expressions (`data["user_input"]` vs `data["safe_table"]`) in [`src/ir/mod.rs`](file:///home/bill/src/flowscope/src/ir/mod.rs) and [`src/engine/propagate.rs`](file:///home/bill/src/flowscope/src/engine/propagate.rs) to eliminate container over-tainting.
- **[COMPLETED] Context-Sensitive Summary Specialization**:
  - Specialize function summaries dynamically when callers pass literal flags (e.g., `format_payload(val, sanitize=True)`).
- **[COMPLETED] CI Baseline Suppression Mode (`flowscope scan --baseline <sarif_file>`)**:
  - Compare new scan results against a committed baseline SARIF to fail CI only on newly introduced vulnerabilities.
- **[COMPLETED] Inline Comment Suppressions**:
  - Support `# flowscope: ignore[CWE-089]`, `# noqa: CWE-078`, and `# nosec` for developer triage.

---

### Option 2: Phase 10 — Production Framework Model Packs (Flask & SQLAlchemy 2.0)
*Focus: Deepening production Python coverage across ORMs and web stacks.*
- **SQLAlchemy 2.0 ORM & Core Model Pack**:
  - Taint sinks: `session.execute(text(...))`, `conn.execute()`, raw `select().where()`.
  - Sanitizers: bound parameters, `bindparam()`, parameterized query builders.
- **Flask Ecosystem Model Pack**:
  - Taint sources: `request.args`, `request.form`, `request.get_json()`, `request.cookies`.
  - Sinks: `render_template_string` (SSTI / `CWE-094`), `redirect(request.args.get('next'))` (Open Redirect / `CWE-601`).
- **Unsafe Deserialization & Cryptography Invariants**:
  - Sinks: `yaml.load(Loader=Loader)`, `pickle.loads()`, `shelve.open()`.
  - Invariants: Weak hash algorithms (`hashlib.md5`, `hashlib.sha1`) without salt.

---

### Option 3: Phase 11 — Multi-Language Frontend Expansion (TypeScript/JS or Go)
*Focus: Expanding beyond Python to polyglot codebases.*
- **TypeScript / JavaScript Frontend**:
  - Tree-sitter parser integration using `tree-sitter-typescript` & `tree-sitter-javascript`.
  - Framework models for Express.js, Next.js API routes, and Fastify.
- **Go Frontend**:
  - Tree-sitter parser integration using `tree-sitter-go`.
  - Framework models for `net/http`, Gin, Fiber, and Echo.

---

### Option 4: Phase 13 — AI Remediation Coordinator & Autonomous Patch Generation
*Spec: [`specs/003-ai-remediation-coordinator`](file:///home/bill/src/flowscope/specs/003-ai-remediation-coordinator/spec.md)*
- Extract isolated source-to-sink AST/CFG context slices from SARIF findings.
- Implement the deterministic re-verification loop that validates auto-generated patches by re-scanning with Flowscope to mathematically prove the vulnerability is neutralized before proposing diffs to developers.

---

### Option 5: Phase 14 — Comprehensive MITRE ATT&CK & CAPEC Taxonomy Expansion
*Spec: [`specs/002-capec-attack-annotation`](file:///home/bill/src/flowscope/specs/002-capec-attack-annotation/spec.md)*
- Complete mapping coverage across all CWE rules to CAPEC attack patterns and ATT&CK matrix techniques (`Enterprise` and `ATLAS` AI matrices).

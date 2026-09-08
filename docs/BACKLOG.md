# Flowscope Future Backlog & Feature Pipeline

**Created**: 2026-09-08  
**Status**: Active Backlog & Strategic Pipeline  

---

## 1. Completed: Developer Tooling & Git / CI Integration (Phase 9)
*Status: Completed & Tested*

- [x] **Native Pre-Commit Hook (`.pre-commit-hooks.yaml`)**:
  Enables zero-friction `pre-commit` integration in developer repos with fast sub-second incremental scanning on staged `.py` files.
- [x] **Project Scaffolding CLI (`flowscope init`)**:
  Scaffolds `.flowscope/`, `.flowscope.yaml`, and custom framework model templates in `.flowscope/models/`.
- [x] **GitHub Action Workflow & SARIF CI Pipeline (`action.yml`, `.github/workflows/flowscope-scan.yml`)**:
  Automated PR and push scanning with SARIF upload to GitHub Code Scanning Alerts and status checks.
- [x] **Interactive Remediation & Auto-Patch CLI (`flowscope fix`)**:
  Inspects findings and applies sanitization wrappers (`html.escape`, `shlex.quote`) or required security guards (`@permission_required`, `@login_required`, `Depends()`).


---

## 2. Production Framework Model Packs Expansion
*Target: Phase 10*

- [ ] **SQLAlchemy 2.0 ORM & Core Model Pack**:
  - Sinks: `session.execute(text(...))`, `conn.execute()`, raw `select().where()`.
  - Sanitizers: bound parameters, `bindparam()`, parameterized queries.
- [ ] **Flask Ecosystem Model Pack**:
  - Sources: `request.args`, `request.form`, `request.values`, `request.get_json()`, `request.cookies`.
  - Sinks: `render_template_string` (SSTI / CWE-094), `redirect(request.args.get('next'))` (Open Redirect / CWE-601).
- [ ] **Unsafe Deserialization & Cryptographic Invariants**:
  - Sinks: `yaml.load(Loader=Loader)`, `pickle.loads()`, `shelve.open()`.
  - Invariants: Weak hash usage (`hashlib.md5`, `hashlib.sha1`) for sensitive operations without salt.

---

## 3. Multi-Language Frontends
*Target: Phase 11*

- [ ] **JavaScript / TypeScript Frontend**:
  - Parser using `tree-sitter-typescript` / `tree-sitter-javascript`.
  - Framework models for Express.js, Next.js API routes, Fastify.
  - Cross-file and microservice taint tracking for Node.js backends.
- [ ] **Go Frontend**:
  - Parser using `tree-sitter-go`.
  - Framework models for `net/http`, Gin, Fiber, Echo.

---

## 4. Release & Comprehensive Documentation (`v0.3.0`)
*Target: Post-Phase 9*

- [ ] Top-level documentation update in `README.md` for `flowscope model`, `flowscope init`, `flowscope fix`, task queues, and benchmark tooling.
- [ ] Release tagging, CHANGELOG generation, and publishing artifacts.


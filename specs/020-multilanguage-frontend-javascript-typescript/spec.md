# Spec 020: Multi-Language Frontend Expansion (JavaScript & TypeScript)

**Version**: 1.0.0  
**Status**: Approved  
**Author**: Flowscope Core Architecture Team  
**Date**: 2026-09-09  

---

## 1. Objectives & User Stories

### User Story 1: JavaScript & TypeScript Language Ingestion & AST Parsing (FR-020-01)
As a security engineer scanning full-stack Node.js and TypeScript applications, I want Flowscope to discover and parse `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, and `.tsx` source files into Flowscope's unified semantic Intermediate Representation (`SourceFile`, `FunctionIr`, `Stmt`, `Expr`), capturing functions (declarations, function expressions, arrow functions, class methods), ES Module imports, and CommonJS `require()` bindings.

### User Story 2: JavaScript / TypeScript Vulnerability Detection & Taint Propagation (FR-020-02)
As a DevSecOps auditor, I want Flowscope to track untrusted dataflow across JavaScript/TypeScript code constructs (template literals `` `${untrusted}` ``, concatenation `+`, object/array destructuring, method chains) and detect major web injection vulnerabilities:
- **Command Injection (`CWE-078`)**: `child_process.exec`, `execSync`, `spawn`, `execFile`.
- **SQL Injection (`CWE-089`)**: `db.query`, `client.query`, `mysql.query`, `pg.query`, `sequelize.query`, `knex.raw`, `prisma.$queryRawUnsafe`.
- **Cross-Site Scripting (`CWE-079`)**: `res.send`, `res.write`, `document.write`, `innerHTML`.
- **Code Injection (`CWE-094`)**: `eval`, `new Function`, `vm.runInContext`, `vm.runInThisContext`.
- **Path Traversal (`CWE-022`)**: `fs.readFile`, `fs.readFileSync`, `fs.createReadStream`, `res.sendFile`, `fs.open`.

### User Story 3: Express.js & Next.js Framework Model Packs (FR-020-03)
As a backend JavaScript/TypeScript developer, I want Flowscope to automatically recognize Express.js route handlers (`app.get`, `app.post`, `router.use`) and Next.js API route handlers (`pages/api/*`, `app/api/*`), treating `req.query`, `req.body`, `req.params`, `req.headers`, `req.cookies`, `req.param()`, and `request.json()` as untrusted input sources.

### User Story 4: Cross-Language Reporting & Coverage Matrix (FR-020-04)
As an AppSec compliance lead, I want `flowscope coverage` and the interactive HTML dashboard to display active detection rule metrics, SARIF output, and vulnerability counts accurately categorized under JavaScript and TypeScript languages.

---

## 2. Functional Requirements

- **FR-020-01 (Language Parser Dispatch)**: Extend `src/ir/` with JavaScript and TypeScript tree-sitter parsers (`tree-sitter-javascript`, `tree-sitter-typescript`), mapping JS/TS AST nodes to `SourceFile` and `FunctionIr`.
- **FR-020-02 (JS/TS Construct Translation)**:
  - Arrow functions `const f = (x) => { ... }` and `(x) => expr`.
  - Function declarations `function f(x) { ... }` and expressions `const f = function(x) { ... }`.
  - Template literals `` `query ${var}` `` $\rightarrow$ `Expr::FString`.
  - CommonJS `require(...)` and ES `import` statements $\rightarrow$ `ImportIr`.
- **FR-020-03 (JS/TS Declarative Rules & Model Packs)**:
  - Create `rules/javascript/cwe-078.yaml`, `rules/javascript/cwe-089.yaml`, `rules/javascript/cwe-079.yaml`, `rules/javascript/cwe-094.yaml`, `rules/javascript/cwe-022.yaml`.
  - Create `rules/javascript/express.yaml` and `rules/javascript/nextjs.yaml`.
- **FR-020-04 (File Discovery)**: Update file collector in `src/cli/mod.rs` to ingest `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx` alongside `.py`.
- **FR-020-05 (Multi-Language Coverage & Benchmarks)**: Ensure `flowscope coverage` and `flowscope compare` incorporate JavaScript/TypeScript rules and language columns.

---

## 3. Success Criteria & Verification

1. `cargo test` passes 100% of test suites with 0 failures across all Rust unit and integration tests.
2. `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` pass with 0 errors/warnings.
3. `flowscope model validate rules/javascript/*.yaml` succeeds with 0 validation errors.
4. Comprehensive integration test suites verifying Express.js SQLi/XSS/Command Injection, Next.js API route taint tracking, and TypeScript typed code analysis pass cleanly.

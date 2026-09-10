# Plan: Phase 11 — Multi-Language Frontend Expansion (JavaScript & TypeScript)

## Architectural Overview
This plan extends Flowscope's semantic IR and taint engine to support JavaScript (`.js`, `.jsx`, `.mjs`, `.cjs`) and TypeScript (`.ts`, `.tsx`), implementing AST parsers using `tree-sitter-javascript` and `tree-sitter-typescript`, creating declarative model packs for Node.js stdlib, Express.js, and Next.js, and integrating multi-language scanning into the CLI and reporting pipeline.

---

## Phase 1: Tree-Sitter JS/TS Parser & Semantic IR Mapping
1. Add `tree-sitter-javascript` and `tree-sitter-typescript` to `Cargo.toml`.
2. Implement JS/TS AST parsing in `src/ir/javascript.rs`:
   - Function declarations, function expressions, arrow functions, and class methods.
   - Variable declarations (`const`, `let`, `var`), assignments, expression statements, returns, and conditionals.
   - Identifier expressions, member expressions (`obj.prop`), call expressions, binary operators (`+`), template literals (mapped to `Expr::FString`), and object/array literals.
   - ES Module `import` and CommonJS `require()` imports mapped to `ImportIr`.
   - Express route handlers (`app.get`, `app.post`, `router.*`) mapped to `RouteInfo`.
3. Update `src/ir/parser.rs` and `src/ir/mod.rs` to route file paths to Python or JS/TS parsers based on extension.

---

## Phase 2: Declarative JavaScript & TypeScript Security Model Packs
1. Create `rules/javascript/cwe-078.yaml` (Command Injection: `child_process.exec`, `execSync`, `spawn`).
2. Create `rules/javascript/cwe-089.yaml` (SQL Injection: `db.query`, `client.query`, `mysql.query`, `pg.query`, `sequelize.query`, `knex.raw`, `prisma.$queryRawUnsafe`).
3. Create `rules/javascript/cwe-079.yaml` (XSS: `res.send`, `res.write`, `document.write`, `innerHTML`).
4. Create `rules/javascript/cwe-094.yaml` (Code Injection: `eval`, `new Function`, `vm.runInContext`).
5. Create `rules/javascript/cwe-022.yaml` (Path Traversal: `fs.readFile`, `fs.readFileSync`, `fs.createReadStream`, `res.sendFile`, `fs.open`).
6. Create `rules/javascript/express.yaml` (Express sources: `req.query`, `req.body`, `req.params`, `req.headers`, `req.cookies`, `req.param`).
7. Create `rules/javascript/nextjs.yaml` (Next.js sources: `req.query`, `req.body`, `req.cookies`, `request.json`, `request.nextUrl.searchParams`).

---

## Phase 3: Engine Ingestion & Multi-Language File Discovery
1. Update `collect_python_files` $\rightarrow$ `collect_source_files` in `src/cli/mod.rs` to discover `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, and `.py`.
2. Update rules loader to discover and load `rules/javascript/` models alongside `rules/python/`.
3. Update `FrameworkType` in `src/ir/mod.rs` to include `Express` and `NextJs`.

---

## Phase 4: Integration Testing & Verification
1. Author `tests/integration/us1_javascript_taint_detection.rs` (Express SQLi, Command Injection, XSS, Path Traversal).
2. Author `tests/integration/us2_typescript_taint_detection.rs` (Typed Next.js API routes, TS arrow functions, typed Express handlers).
3. Author `tests/integration/us3_polyglot_repository_scan.rs` (Mixed Python + TypeScript microservices repository scan).
4. Register test suites in `Cargo.toml`.
5. Verify with `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, and `flowscope model validate`.

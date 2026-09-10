# Tasks: specs/020-multilanguage-frontend-javascript-typescript

## Phase 1: Tree-Sitter JS/TS Parser & Semantic IR Mapping
- [x] T001: Extend `Cargo.toml` with `tree-sitter-javascript` and `tree-sitter-typescript`
- [x] T002: Add `Express` and `NextJs` to `FrameworkType` in `src/ir/mod.rs`
- [x] T003: Implement `src/ir/javascript.rs` for JS and TS tree-sitter AST to semantic IR translation
- [x] T004: Update `src/ir/parser.rs` to route by file extension to Python or JS/TS parsers

## Phase 2: Declarative JavaScript/TypeScript Security Models
- [x] T005: Create `rules/javascript/cwe-078.yaml` for OS Command Injection
- [x] T006: Create `rules/javascript/cwe-089.yaml` for SQL Injection
- [x] T007: Create `rules/javascript/cwe-079.yaml` for Cross-Site Scripting (XSS)
- [x] T008: Create `rules/javascript/cwe-094.yaml` for Code Injection
- [x] T009: Create `rules/javascript/cwe-022.yaml` for Path Traversal
- [x] T010: Create `rules/javascript/express.yaml` for Express.js framework sources, sinks, and sanitizers
- [x] T011: Create `rules/javascript/nextjs.yaml` for Next.js API route sources, sinks, and sanitizers

## Phase 3: CLI File Discovery & Multi-Ruleset Ingestion
- [x] T012: Update `src/cli/mod.rs` file collection from Python-only to polyglot (`.py`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`)
- [x] T013: Update `src/rules/loader.rs` to load rules from both `rules/python` and `rules/javascript`

## Phase 4: Integration Testing & Verification
- [x] T014: Author `tests/integration/us1_javascript_taint_detection.rs`
- [x] T015: Author `tests/integration/us2_typescript_taint_detection.rs`
- [x] T016: Author `tests/integration/us3_polyglot_repository_scan.rs`
- [x] T017: Register new tests in `Cargo.toml` and verify quality gates (`cargo test`, `cargo clippy`, `cargo fmt`, `flowscope model validate`)

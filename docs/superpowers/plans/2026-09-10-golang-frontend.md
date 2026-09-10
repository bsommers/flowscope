# Go Language Frontend Support (Phase 11 / Spec 022) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add native Go language scanning support to Flowscope via `tree-sitter-go`, AST-to-IR lowering, web framework synthesizers (`net/http`, Gin, Chi, Fiber, Echo), and security model packs for CWE-089, CWE-078, CWE-022, CWE-079, and CWE-601.

**Architecture:** Implement `src/ir/golang.rs` converting Go AST to Flowscope's unified semantic IR (`SourceFile`, `FunctionIr`, `Stmt`, `Expr`, `CallTarget`, `ImportIr`). Wire framework route and source detection into IR analysis. Provide YAML model packs in `rules/go/` and integrate `.go` file discovery into polyglot scan pipelines and the coverage matrix.

**Tech Stack:** Rust (edition 2024), `tree-sitter`, `tree-sitter-go` (0.23.4 / 0.25+), YAML rule engine.

## Global Constraints
- Pure Rust single-binary distribution with zero external runtime dependencies.
- Zero breaking changes to existing Python and JavaScript/TypeScript analysis engines.
- Strict compiler warning cleanliness (`cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`).

---

### Task 1: Go Dependency Setup & Tree-Sitter Parser Adapter

**Files:**
- Modify: `Cargo.toml`
- Create: `src/ir/golang.rs`
- Modify: `src/ir/mod.rs`
- Modify: `src/ir/parser.rs`
- Test: `tests/integration/us_golang_parser.rs`

**Interfaces:**
- Consumes: `tree_sitter_go::LANGUAGE`
- Produces: `pub fn parse_golang_file(path: &std::path::Path, content: &str) -> Option<SourceFile>`

- [ ] **Step 1: Write integration test for Go parsing in `tests/integration/us_golang_parser.rs`**
  - Test top-level functions `func Handler(w http.ResponseWriter, r *http.Request)`.
  - Test receiver methods `func (s *Server) HandleQuery(query string) string`.
  - Test imports (`import "fmt"` and `import ( "os/exec"; myhttp "net/http" )`).
  - Test inline comment suppressions (`// flowscope: ignore[CWE-089]` and `// nosec`).
- [ ] **Step 2: Add `tree-sitter-go = "0.23.4"` to `Cargo.toml` and register test**
- [ ] **Step 3: Implement AST traversal in `src/ir/golang.rs`**
  - Translate Go functions, receiver methods, parameters, return statements, variable assignments (`:=` and `=`), calls, binary operators, and string concatenations.
  - Parse package imports and alias bindings.
  - Extract comment suppressions into `SourceFile.comment_suppressions`.
- [ ] **Step 4: Wire Go parser dispatch in `src/ir/mod.rs` and `src/ir/parser.rs`**
- [ ] **Step 5: Run tests and verify passing**
  - `cargo test --test us_golang_parser`
- [ ] **Step 6: Commit changes**
  - `git commit -m "feat(ir): implement tree-sitter Go parser and AST lowering (Task 1)"`

---

### Task 2: Framework Route Synthesizers & Sources

**Files:**
- Modify: `src/ir/mod.rs`
- Modify: `src/ir/golang.rs`
- Modify: `src/engine/services.rs` (or framework detectors)
- Test: `tests/integration/us_golang_frameworks.rs`

**Interfaces:**
- Consumes: `FrameworkType`, `RouteInfo`
- Produces: Framework route annotations for Go web frameworks (`net/http`, Gin, Chi, Fiber, Echo)

- [ ] **Step 1: Write integration tests for Go frameworks in `tests/integration/us_golang_frameworks.rs`**
  - Test `http.HandleFunc("/api/v1/run", handler)` detection.
  - Test Gin `r.GET("/search", handleSearch)` and source extraction `c.Query("q")`.
  - Test Chi `r.Get("/user/{id}", getUser)` and source extraction `chi.URLParam(r, "id")`.
  - Test Fiber and Echo route handlers.
- [ ] **Step 2: Extend `FrameworkType` with Go variants (`GoNetHttp`, `GoGin`, `GoChi`, `GoFiber`, `GoEcho`)**
- [ ] **Step 3: Implement route and source extraction in `src/ir/golang.rs`**
- [ ] **Step 4: Run framework tests and ensure they pass**
  - `cargo test --test us_golang_frameworks`
- [ ] **Step 5: Commit changes**
  - `git commit -m "feat(ir): add Go web framework route and source synthesizers (Task 2)"`

---

### Task 3: Go Security Model Packs (`rules/go/`)

**Files:**
- Create: `rules/go/cwe-089.yaml`
- Create: `rules/go/cwe-078.yaml`
- Create: `rules/go/cwe-022.yaml`
- Create: `rules/go/cwe-079.yaml`
- Create: `rules/go/cwe-601.yaml`
- Test: `tests/integration/us_golang_taint_propagation.rs`

**Interfaces:**
- Consumes: Flowscope rule engine YAML format (`rules::RuleEngine`)
- Produces: Go sink, source, and sanitizer rule sets

- [ ] **Step 1: Author failing integration test in `tests/integration/us_golang_taint_propagation.rs`**
  - Test CWE-089: `r.URL.Query().Get("id")` flowing into `db.Query(fmt.Sprintf(...))` is flagged, while parameterized query `db.Query("SELECT ... WHERE id = ?", id)` is clean.
  - Test CWE-078: `c.Query("cmd")` flowing into `exec.Command(cmd)` is flagged.
  - Test CWE-022: `r.FormValue("file")` flowing into `os.Open(file)` is flagged, while `filepath.Clean(file)` sanitizes.
  - Test CWE-079: untrusted input written via `w.Write([]byte(val))` is flagged.
  - Test CWE-601: untrusted URL in `http.Redirect(w, r, target, ...)` is flagged.
- [ ] **Step 2: Create YAML rule files in `rules/go/`**
- [ ] **Step 3: Register `rules/go/` into embedded rule loader in `src/rules/mod.rs`**
- [ ] **Step 4: Run integration tests and verify taint propagation passes**
  - `cargo test --test us_golang_taint_propagation`
- [ ] **Step 5: Commit changes**
  - `git commit -m "feat(rules): add Go security model packs for CWE-089, 078, 022, 079, 601 (Task 3)"`

---

### Task 4: Multi-Language Engine & Coverage Matrix Integration

**Files:**
- Modify: `src/engine/mod.rs`
- Modify: `src/cli/scan.rs`
- Modify: `src/report/coverage.rs`
- Modify: `src/remediation/context.rs`
- Test: `tests/integration/us_golang_polyglot.rs`

**Interfaces:**
- Consumes: Multi-language source file discovery
- Produces: Unified polyglot scanning and coverage matrix reporting for Go

- [ ] **Step 1: Write polyglot integration test in `tests/integration/us_golang_polyglot.rs`**
  - Create mixed project with Python (`.py`), TypeScript (`.ts`), and Go (`.go`).
  - Scan repository and verify findings across all three languages in a single SARIF output.
- [ ] **Step 2: Update file discovery in `src/engine/mod.rs` and `src/cli/scan.rs` for `.go`**
- [ ] **Step 3: Update `src/report/coverage.rs` to include Go in coverage heatmaps**
- [ ] **Step 4: Update language detection in `src/remediation/context.rs`**
- [ ] **Step 5: Run tests and verify multi-language scanning**
  - `cargo test --test us_golang_polyglot`
- [ ] **Step 6: Commit changes**
  - `git commit -m "feat(engine): integrate Go into polyglot scan and coverage matrix (Task 4)"`

---

### Task 5: Quality Gates & Verification

**Files:**
- Modify: `docs/BACKLOG.md`
- Test: Entire test suite (`cargo test`)

- [ ] **Step 1: Run complete test suite `cargo test`**
- [ ] **Step 2: Run linter `cargo clippy --all-targets -- -D warnings`**
- [ ] **Step 3: Run formatter check `cargo fmt --check`**
- [ ] **Step 4: Update `docs/BACKLOG.md` marking Phase 11 complete**
- [ ] **Step 5: Commit final changes**
  - `git commit -m "docs(backlog): update backlog with completed Phase 11 Go support (Task 5)"`

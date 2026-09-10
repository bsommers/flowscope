# Go Language Frontend Support Design Spec

**Date**: 2026-09-10  
**Phase**: Phase 11 / Spec 022  
**Status**: Approved  

---

## 1. Overview & Purpose

Flowscope currently supports Python (`tree-sitter-python`) and JavaScript / TypeScript (`tree-sitter-javascript`, `tree-sitter-typescript`). This specification introduces native **Go** language parsing, AST-to-IR lowering, framework synthesizers, security model packs, and polyglot scan integration.

Target Go web frameworks and standard libraries:
- Standard library `net/http`
- Popular routers and microframeworks: **Gin**, **Chi**, **Fiber**, and **Echo**

Target Vulnerabilities:
- `CWE-089` (SQL Injection)
- `CWE-078` (Command Injection)
- `CWE-022` (Path Traversal)
- `CWE-079` (Cross-Site Scripting)
- `CWE-601` (Open Redirect)

---

## 2. Architecture & Components

### 2.1 Dependency & Parsing Adapter (`src/ir/golang.rs`)
- Dependency: `tree-sitter-go` in `Cargo.toml`.
- File Extension Matching: `.go` files.
- Parser Translation:
  - `function_declaration` -> `FunctionIr` (name, parameters, body, line).
  - `method_declaration` -> `FunctionIr` with receiver struct bindings.
  - `short_var_declaration` (`x := y`) and `var_declaration` -> `Stmt::Assign`.
  - `assignment_statement` (`x = y`) -> `Stmt::Assign`.
  - `call_expression` -> `Expr::Call` / `CallTarget`.
  - `binary_expression` (`a + b`) and `fmt.Sprintf` calls -> string formatting & concatenation representation.
  - Control flow: `if_statement`, `for_statement`, `return_statement`, `defer_statement`.
  - `import_declaration` -> `ImportIr` (single imports and grouped `import (...)` blocks with optional aliases).
  - Comments: Extract inline comments (`// flowscope: ignore[...]` and `// nosec`) into `SourceFile.comment_suppressions`.

### 2.2 Framework Route & Source Synthesizers
Add framework variants to `FrameworkType`:
- `FrameworkType::GoNetHttp`
- `FrameworkType::GoGin`
- `FrameworkType::GoChi`
- `FrameworkType::GoFiber`
- `FrameworkType::GoEcho`

**Sources**:
- `net/http`: `r.URL.Query().Get(...)`, `r.FormValue(...)`, `r.PostFormValue(...)`, `r.Body`, `r.Header.Get(...)`, `r.Cookie(...)`.
- Gin: `c.Query(...)`, `c.Param(...)`, `c.PostForm(...)`, `c.GetHeader(...)`, `c.Cookie(...)`, `c.Request.Body`.
- Chi: `chi.URLParam(r, ...)`, `r.URL.Query()`, `r.FormValue(...)`.
- Fiber: `c.Query(...)`, `c.Params(...)`, `c.FormValue(...)`, `c.Body()`.
- Echo: `c.QueryParam(...)`, `c.Param(...)`, `c.FormValue(...)`, `c.Request().Body`.

### 2.3 Go Security Model Packs (`rules/go/`)
- `rules/go/cwe-089.yaml`: `db.Query`, `db.Exec`, `db.QueryRow`, `tx.Query`, `tx.Exec`, `gorm.DB.Raw`, `gorm.DB.Where` sinks; parameterized query sanitizers.
- `rules/go/cwe-078.yaml`: `os/exec.Command`, `os/exec.CommandContext` sinks.
- `rules/go/cwe-022.yaml`: `os.Open`, `os.ReadFile`, `os.Create`, `ioutil.ReadFile`, `http.Dir` sinks; `filepath.Clean` sanitizers.
- `rules/go/cwe-079.yaml`: `template.HTML`, unescaped raw `w.Write([]byte(...))` sinks; `html.EscapeString` sanitizers.
- `rules/go/cwe-601.yaml`: `http.Redirect`, `c.Redirect` sinks.

### 2.4 Multi-Language & Coverage Matrix Integration
- Unified multi-language scanning handles repositories mixing Go, Python, and JS/TS.
- Coverage matrix (`flowscope coverage`) reports Go rule counts and propagation depths.
- Dashboard (`flowscope report`, `flowscope scan --format html`) and SARIF outputs reflect Go findings.

---

## 3. Testing & Verification

1. `tests/integration/us_golang_parser.rs`: Unit testing Go parser, struct methods, import blocks, and suppressions.
2. `tests/integration/us_golang_taint_propagation.rs`: Taint propagation through Go variables, parameters, and return values.
3. `tests/integration/us_golang_frameworks.rs`: Route detection and taint extraction across `net/http`, Gin, Chi, Fiber, and Echo.
4. `tests/integration/us_golang_polyglot.rs`: Full scan on a polyglot Python + TS + Go repository.
5. Quality gates: `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`.

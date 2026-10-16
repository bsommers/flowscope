# Technology Stack

**Analysis Date:** 2026-10-16

## Languages

**Primary:**
- Rust (Edition 2024, MSRV 1.89.0) - Core SAST taint analysis engine, CLI binary, IR parsers, SARIF/HTML/PDF/Markdown report generators, LSP 3.17 server, and AI remediation orchestrator (`src/`, `tests/`)

**Secondary:**
- Python 3 (3.11+ in CI, 3.14 local) - Benchmark evaluation harness, corpus ingestion (PrimeVul, DiverseVul, CVEfixes), and statistical scaling metrics (`eval/`)
- TypeScript 5.3.3 (target ES2022 / CommonJS) - Cursor and VS Code language client extension (`editors/cursor-vscode/src/extension.ts`)
- POSIX Shell / Bash - Release packaging, universal one-line installer, benchmark runner, and generated `gh_pr.sh` PR dispatch scripts (`scripts/`, `src/report/pr.rs`)
- YAML / JSON - Declarative taint rule definitions, security invariants, framework model packs, and MITRE CWE/CAPEC/ATT&CK taxonomy mappings (`rules/`)

## Runtime

**Environment:**
- Native compiled Rust binary (`flowscope` v0.4.2) with zero runtime language interpreter requirements for scanning
- Python 3 standard-library runtime (for `eval/` benchmark harness only; see `decisions/0004-evaluation-harness-language.md`)
- Node.js / VS Code Extension Host (`^1.75.0`, `@types/node` `^20.11.0`) for the IDE extension (`editors/cursor-vscode/`)

**Package Manager:**
- Cargo 1.89.0 (`Cargo.toml`)
- Lockfile: `Cargo.lock` present (`editors/cursor-vscode/package.json` and `eval/pyproject.toml` have no committed lockfiles)

## Frameworks

**Core:**
- `clap` 4.6.6 (`derive` feature) - CLI argument parsing and subcommand dispatch (`src/cli/args.rs`, `src/cli/mod.rs`)
- `tree-sitter` 0.26.13 - Zero-build incremental AST parsing for target source languages (`src/ir/parser.rs`, `src/ir/javascript.rs`, `src/ir/golang.rs`)
- `petgraph` 0.8.3 - Call graph construction, Tarjan's Strongly Connected Components (SCC) condensation, and reverse topological traversal (`src/engine/propagate.rs`, `src/ir/cfg.rs`, `src/ir/dfg.rs`)
- `vscode-languageclient` `^9.0.1` - LSP client bindings in the VS Code / Cursor extension (`editors/cursor-vscode/package.json`)

**Testing:**
- Rust built-in test runner (`cargo test`) - Unit tests plus 109 integration and contract test suites declared in `Cargo.toml` (`tests/integration/`, `tests/contract/`)
- `pytest` - Evaluation harness unit and integration tests (`eval/pyproject.toml`, `eval/tests/`)

**Build/Dev:**
- `cargo` / `rustc` (MSRV `1.89.0` enforced in `clippy.toml`) - Native compilation and test execution
- `rustfmt` (`rustfmt.toml`, `edition = "2024"`, `max_width = 100`) - Code formatting
- `clippy` (`clippy.toml`, `cargo clippy --all-targets -- -D warnings`) - Static linting
- `cross` (`https://github.com/cross-rs/cross`) - Multi-architecture Linux musl and aarch64 cross-compilation in `.github/workflows/release.yml`
- `tsc` (`typescript` `^5.3.3`) - TypeScript compilation for `editors/cursor-vscode/`

## Key Dependencies

**Critical:**
- `tree-sitter` 0.26.13 + grammar crates:
  - `tree-sitter-python` 0.25.0 - Python AST parsing (`src/ir/parser.rs`)
  - `tree-sitter-javascript` 0.25.0 - JavaScript/JSX AST parsing (`src/ir/javascript.rs`)
  - `tree-sitter-typescript` 0.23.2 - TypeScript/TSX AST parsing (`src/ir/javascript.rs`)
  - `tree-sitter-go` 0.25.0 - Go AST parsing (`src/ir/golang.rs`)
  - `tree-sitter-proto` 0.6.0 - Protocol Buffer (`.proto`) service contract parsing (`src/contracts/grpc.rs`)
- `petgraph` 0.8.3 - Directed graph data structures for Control Flow Graphs (CFG), Data Flow Graphs (DFG), and interprocedural call graphs (`src/engine/`)
- `serde` 1.0.229 + `serde_json` 1.0.151 + `serde_yaml` 0.9.34 - Serialization/deserialization for SARIF v2.1.0 (`src/sarif/`), YAML taint/invariant rules (`src/rules/`), OpenAPI contracts (`src/contracts/openapi.rs`), function summary caches (`src/engine/cache.rs`), and JSON-RPC 2.0 LSP messages (`src/lsp/`)
- `twox-hash` 2.1.4 (`xxhash64` feature, `default-features = false`) - Compiler-version-stable `XxHash64` hashing for persisted function summary cache keys (`src/engine/cache.rs`)
- `regex` 1 - Pattern matching for hardcoded secrets, rule matching, and OpenAPI/route extraction (`src/engine/invariants.rs`, `src/rules/`)

**Infrastructure:**
- `ureq` 2.12.1 (`json` feature) - Synchronous HTTP client for LLM remediation providers (`src/remediation/provider/`) and GitHub REST API PR creation (`src/report/pr.rs`)
- `tempfile` 3.27.0 - Ephemeral sandbox directories for patch verification (`src/remediation/verify.rs`, `src/cli/pr.rs`)

## Configuration

**Environment:**
- Configured via CLI flags (`src/cli/args.rs`) and optional `FLOWSCOPE_*` / provider environment variables (`src/cli/mod.rs`, `src/engine/cache.rs`, `src/remediation/provider/`):
  - `FLOWSCOPE_RULES_DIR` - Override default taint rules path (`rules/` or `rules/python/`)
  - `FLOWSCOPE_INVARIANTS_DIR` - Override default invariant rules path (`rules/invariants/`)
  - `FLOWSCOPE_MAPPINGS_PATH` - Override MITRE taxonomy catalog path (`rules/mappings/mitre.json`)
  - `FLOWSCOPE_CACHE_DIR` - Override persisted summary cache directory (default `.flowscope/`)
  - `FLOWSCOPE_BENCHMARK_CORPUS_DIR` - Override benchmark corpus path for `flowscope compare`
  - `FLOWSCOPE_NO_BANNER` - Suppress CLI ASCII banner output on stderr
  - `FLOWSCOPE_DEBUG_CACHE` - Emit cache hit/miss diagnostics during scans
  - `FLOWSCOPE_TEST_WORK_BUDGET` - Override interprocedural summary work budget in tests
  - `FLOWSCOPE_GH_BIN` - Override `gh` CLI binary path during PR dispatch

**Build:**
- `Cargo.toml` - Single-package Rust manifest (edition 2024) with library (`src/lib.rs`), binary (`src/main.rs`), and 109 test targets
- `clippy.toml` - Enforces `msrv = "1.89.0"`
- `rustfmt.toml` - Enforces `edition = "2024"`, `max_width = 100`, `use_field_init_shorthand = true`, `use_try_shorthand = true`
- `editors/cursor-vscode/tsconfig.json` & `editors/cursor-vscode/package.json` - VS Code extension build configuration
- `eval/pyproject.toml` - Pytest configuration (`testpaths = ["tests"]`, zero third-party dependencies)

## Platform Requirements

**Development:**
- Rust toolchain `>= 1.89.0` with C toolchain (required to compile bundled `tree-sitter-*` C grammars)
- `git` CLI in `PATH` (used by remote repo scanning tests and `flowscope pr` tests)
- Optional: Python 3.11+ with `pytest` for running `eval/` tests; Node.js 20+ with `npm` for building `editors/cursor-vscode/`

**Production:**
- Standalone native binary (`flowscope`) + `rules/` directory bundle
- Target triples built in `.github/workflows/release.yml` and `scripts/package_release.sh`:
  - `x86_64-unknown-linux-gnu`
  - `x86_64-unknown-linux-musl`
  - `aarch64-unknown-linux-gnu`
  - `x86_64-apple-darwin`
  - `aarch64-apple-darwin`
  - `x86_64-pc-windows-msvc`

---

*Stack analysis: 2026-10-16*

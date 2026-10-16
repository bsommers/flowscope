# Codebase Structure

**Analysis Date:** 2026-10-16

## Directory Layout

```
flowscope/
├── src/                    # Core Rust library and CLI binary source code
│   ├── cli/                # CLI argument parsing and subcommand handlers
│   ├── contracts/          # OpenAPI (JSON/YAML) and gRPC (.proto) contract parsers
│   ├── engine/             # Interprocedural taint engine, summaries, naming, cache, invariants
│   ├── git/                # Remote Git URL sandboxing and provenance extraction
│   ├── ir/                 # Language-agnostic IR, CFG, DFG, and Tree-Sitter frontends
│   ├── lsp/                # Language Server Protocol (LSP 3.17) stdio server
│   ├── remediation/        # AI and AST automated patch generation and re-verification
│   │   └── provider/       # Pluggable LLM providers (Anthropic, OpenAI, Gemini, Ollama, Mock)
│   ├── report/             # Markdown, HTML dashboard, PDF, diagram, coverage, compare, and PR renderers
│   ├── rules/              # YAML rule/model loaders, schema validation, and MITRE mappings
│   ├── sarif/              # SARIF v2.1.0 data model and JSON serializer
│   ├── lib.rs              # Library crate root exposing public modules
│   └── main.rs             # Binary entrypoint wrapper around `flowscope::run()`
├── rules/                  # Built-in declarative YAML detection rules, models, and taxonomies
│   ├── go/                 # Go CWE rules and framework models (net/http, Gin, Chi, Fiber, Echo)
│   ├── invariants/         # Non-taint security invariant rules (CWE-287, 327, 352, 798, 862)
│   ├── javascript/         # JS/TS CWE rules and framework models (Express, Next.js, Fastify, Koa)
│   ├── mappings/           # MITRE CWE-to-CAPEC and ATT&CK taxonomy mapping catalog (`mitre.json`)
│   └── python/             # Python CWE rules and framework models (FastAPI, Django, Flask, SQLAlchemy)
├── tests/                  # Integration, contract, unit tests, and language fixtures
│   ├── common/             # Shared test harness helpers
│   ├── contract/           # Schema, CLI flag, SARIF, and benchmark gate contract tests
│   ├── fixtures/           # Synthetic vulnerable/safe test fixtures (Python, JS/TS, Go, contracts)
│   ├── integration/        # End-to-end feature and CWE detection test targets
│   └── unit/               # Unit tests for internal modules
├── eval/                   # Python evaluation & multi-scanner benchmarking harness (`uv` project)
├── editors/                # IDE extensions
│   └── cursor-vscode/      # VS Code and Cursor IDE extension client for `flowscope lsp`
├── specs/                  # Feature design specifications, contracts, and research docs (001–021)
├── decisions/              # Architecture Decision Records (ADRs 0001–0004)
├── docs/                   # User guides, CLI reference, benchmark reports, and roadmaps
├── audit/                  # External/internal security & benchmark audit reports
├── packaging/              # Distribution formulas (`packaging/homebrew/flowscope.rb`)
├── scripts/                # Release packaging, install, benchmark, and dual-remote git sync scripts
├── Cargo.toml              # Rust package manifest and integration test target declarations
└── action.yml              # Composite GitHub Action definition for CI/CD SARIF scanning
```

## Directory Purposes

**`src/cli/`:**
- Purpose: Command-line interface definition and subcommand execution logic.
- Contains: `clap` derive structs and handlers for `scan`, `init`, `fix`, `model`, `diagram`, `report`, `coverage`, `compare`, `lsp`, and `pr`.
- Key files: `src/cli/mod.rs`, `src/cli/args.rs`, `src/cli/fix.rs`, `src/cli/init.rs`, `src/cli/model.rs`, `src/cli/pr.rs`

**`src/ir/`:**
- Purpose: Multi-language Tree-Sitter parsing and lowering into Flowscope's unified intermediate representation, control-flow graph, and data-flow graph.
- Contains: IR data types, Python parser, JavaScript/TypeScript parser, Go parser, CFG builder, and DFG path builder.
- Key files: `src/ir/mod.rs`, `src/ir/parser.rs`, `src/ir/javascript.rs`, `src/ir/golang.rs`, `src/ir/cfg.rs`, `src/ir/dfg.rs`

**`src/engine/`:**
- Purpose: Core static analysis engine performing naming resolution, fixed-point function summary computation, field/DTO-sensitive taint propagation, invariant checks, cross-service RPC linking, and caching.
- Contains: Pure analysis algorithms and domain models with zero I/O outside `src/engine/cache.rs`.
- Key files: `src/engine/mod.rs`, `src/engine/propagate.rs`, `src/engine/summary.rs`, `src/engine/naming.rs`, `src/engine/invariants.rs`, `src/engine/services.rs`, `src/engine/tasks.rs`, `src/engine/cache.rs`, `src/engine/model.rs`

**`src/rules/`:**
- Purpose: Deserialization, validation, and merging of CWE taint rules, declarative framework model packs, security invariants, and MITRE attack mappings.
- Contains: Serde models, directory/file discovery routines, and schema validators.
- Key files: `src/rules/mod.rs`, `src/rules/loader.rs`, `src/rules/model.rs`, `src/rules/schema.rs`

**`src/contracts/`:**
- Purpose: Parsing external service boundary specifications for cross-service taint tracking.
- Contains: OpenAPI v3 JSON/YAML parser and Protobuf v2/v3 `.proto` parser.
- Key files: `src/contracts/mod.rs`, `src/contracts/openapi.rs`, `src/contracts/grpc.rs`

**`src/sarif/` & `src/report/`:**
- Purpose: Rendering `ScanRun` results into standardized SARIF v2.1.0 and human-facing reports, charts, diagrams, and PR artifacts.
- Contains: SARIF serializer, HTML dashboard generator, native PDF writer, Mermaid/ASCII flow diagram builder, coverage matrix generator, scanner benchmark comparator, and PR generator.
- Key files: `src/sarif/serialize.rs`, `src/sarif/model.rs`, `src/report/mod.rs`, `src/report/html.rs`, `src/report/pdf.rs`, `src/report/diagram.rs`, `src/report/coverage.rs`, `src/report/compare.rs`, `src/report/pr.rs`

**`src/remediation/`:**
- Purpose: Automated vulnerability patching via deterministic AST templates or LLM providers with closed-loop re-verification.
- Contains: Vulnerable code context slicer, interactive CLI prompt wizard, in-memory re-scan verifier, and HTTP LLM client adapters.
- Key files: `src/remediation/mod.rs`, `src/remediation/context.rs`, `src/remediation/verify.rs`, `src/remediation/interactive.rs`, `src/remediation/provider/mod.rs`

**`src/lsp/`:**
- Purpose: Real-time IDE linting server implementing LSP 3.17 over stdio.
- Contains: JSON-RPC 2.0 transport framing, LSP types, document state cache, diagnostic publisher, and quick-fix code action provider.
- Key files: `src/lsp/mod.rs`, `src/lsp/handler.rs`, `src/lsp/protocol.rs`

**`rules/`:**
- Purpose: Built-in declarative YAML rule definitions and taxonomy catalogs loaded at runtime.
- Contains: Language-specific CWE rules (`cwe-*.yaml`), framework model packs (`fastapi.yaml`, `django.yaml`, `express.yaml`, `gin.yaml`, etc.), invariant rules (`rules/invariants/*.yaml`), and MITRE CWE/CAPEC/ATT&CK mappings (`rules/mappings/mitre.json`).
- Key files: `rules/mappings/mitre.json`, `rules/python/cwe-089.yaml`, `rules/javascript/cwe-079.yaml`, `rules/go/cwe-078.yaml`, `rules/invariants/cwe-862.yaml`

**`eval/`:**
- Purpose: Standalone Python evaluation harness (`uv`-managed) that benchmarks Flowscope against Bandit and Semgrep on the `bsommers/synth` corpus.
- Contains: Benchmark runner, SARIF ingestors, precision/recall/latency scorers, and report generators.
- Key files: `eval/pyproject.toml`, `eval/harness.py`, `eval/flowscope_runner.py`, `eval/metrics.py`

## Key File Locations

**Entry Points:**
- `src/main.rs`: Binary entry point calling `flowscope::run()`.
- `src/lib.rs`: Library root exporting public modules and `pub use cli::run;`.
- `src/cli/mod.rs`: Main CLI command dispatcher (`run`, `run_cli`, `run_with_args`).
- `src/lsp/mod.rs`: LSP stdio server loop (`run_server`).

**Configuration:**
- `Cargo.toml`: Rust crate metadata, dependencies, and explicit `[[test]]` target registrations.
- `rustfmt.toml` & `clippy.toml`: Rust formatting and linter configuration.
- `action.yml`: GitHub Action configuration for CI integration.
- `editors/cursor-vscode/package.json`: VS Code / Cursor extension manifest.

**Core Logic:**
- `src/ir/parser.rs`: Multi-language file router (`parse_file`) and Python Tree-Sitter CST-to-IR lowering.
- `src/ir/javascript.rs`: JavaScript and TypeScript Tree-Sitter CST-to-IR lowering.
- `src/ir/golang.rs`: Go Tree-Sitter CST-to-IR lowering.
- `src/engine/propagate.rs`: Intraprocedural and summary-composed interprocedural taint propagation (`analyze_function_composed`, `analyze_for_cwe`).
- `src/engine/summary.rs`: Fixed-point interprocedural summary computation (`compute_summaries_with_budget`).
- `src/engine/naming.rs`: Import resolution and class hierarchy analysis (`build`, `build_class_hierarchy_index`).
- `src/engine/invariants.rs`: Route guard, CSRF, hardcoded secret, and weak crypto invariant checker (`check_invariants_for_file`).

**Testing:**
- `tests/common/mod.rs`: Shared test helpers for invoking the scanner and parsing SARIF output.
- `tests/contract/`: Contract tests verifying SARIF schema compliance, CLI flags, cache schema, and recall gates (`tests/contract/test_benchmark_scoring_gate.rs`).
- `tests/integration/`: 125+ integration test suites organized by CWE (`cwe_*.rs`), user story (`us*.rs`), and capability (`test_*.rs`).
- `tests/fixtures/`: Multi-language test fixtures consumed by integration and contract tests.

## Naming Conventions

**Files:**
- Rust source modules: `snake_case.rs` (e.g., `src/engine/propagate.rs`, `src/contracts/openapi.rs`).
- Multi-file Rust modules: directory with `mod.rs` (e.g., `src/engine/mod.rs`, `src/remediation/provider/mod.rs`).
- CWE detection rule files: `cwe-<3-digit-id>.yaml` in lowercase `kebab-case` (e.g., `rules/python/cwe-089.yaml`).
- Framework model pack files: `<framework_name>.yaml` in `snake_case` (e.g., `rules/python/fastapi.yaml`, `rules/go/fiber_echo.yaml`).
- Integration test files: `snake_case.rs` prefixed with `cwe_`, `us<N>_`, or `test_` (e.g., `tests/integration/cwe_089.rs`, `tests/integration/test_class_hierarchy_and_interfaces.rs`). Every new integration test file in `tests/integration/` or `tests/contract/` **must** be registered with a `[[test]]` block in `Cargo.toml`.

**Directories:**
- Rust modules and test categories: lowercase single-word or `snake_case` (`src/remediation/`, `tests/integration/`).
- Specification directories: `<3-digit-phase>-<kebab-case-slug>` (e.g., `specs/021-ai-assisted-code-remediation/`).
- ADR files: `<4-digit-number>-<kebab-case-title>.md` in `decisions/`.

## Where to Add New Code

**New Language Frontend:**
- Primary code: Create `src/ir/<language>.rs` lowering Tree-Sitter nodes into `SourceFile` (`src/ir/mod.rs`), register the module in `src/ir/mod.rs`, dispatch the file extension in `src/ir/parser.rs:24-38` (`parse_file`) and `src/cli/mod.rs:942-985` (`collect_python_files`), and add language rules under `rules/<language>/` with loader wiring in `src/rules/loader.rs`.
- Tests: Add fixtures under `tests/fixtures/<language>/`, create `tests/integration/us_<language>_*.rs`, and register `[[test]]` entries in `Cargo.toml`.

**New Detection Rule or Framework Model Pack:**
- Primary code: Add or extend YAML files in `rules/python/`, `rules/javascript/`, `rules/go/`, or `rules/invariants/`. If adding new schema fields, update `src/rules/model.rs`, `src/rules/schema.rs`, and `src/rules/loader.rs`.
- Tests: Add fixture cases in `tests/fixtures/` and an integration test in `tests/integration/` (registered in `Cargo.toml`).

**New Taint Propagation or Interprocedural Capability:**
- Primary code: Extend IR types in `src/ir/mod.rs` if new AST semantics are needed, update summary facts in `src/engine/model.rs` and `src/engine/summary.rs` (bumping `CACHE_VERSION` in `src/engine/cache.rs:26` if `StoredSummary` changes), and implement propagation logic in `src/engine/propagate.rs`.
- Tests: Add integration test in `tests/integration/` and verify no regression in `tests/contract/test_benchmark_scoring_gate.rs`.

**New CLI Subcommand or Flag:**
- Primary code: Define arguments in `src/cli/args.rs`, add subcommand module in `src/cli/<subcommand>.rs`, and wire dispatch in `src/cli/mod.rs:145-282`. Update `README.md` and `docs/CLI_REFERENCE.md` per `AGENTS.md`.
- Tests: Add contract/integration test in `tests/contract/` or `tests/integration/` and register in `Cargo.toml`.

**New Remediation LLM Provider:**
- Primary code: Implement `RemediationProvider` in `src/remediation/provider/<provider>.rs` and register it in `src/remediation/provider/mod.rs`.

## Special Directories

**`.flowscope/` (Runtime Working Directory):**
- Purpose: Stores the local persisted function summary cache (`.flowscope/summary-cache.json`) and project-local custom framework model packs initialized by `flowscope init`.
- Generated: Yes (at scan runtime or via `flowscope init`).
- Committed: No.

**`dist/`:**
- Purpose: Contains pre-packaged release tarballs and SHA-256 checksums produced by `scripts/package_release.sh`.
- Generated: Yes.
- Committed: Yes (release artifacts tracked in repo).

**`specs/` & `decisions/`:**
- Purpose: Historical and active specification documents (`specs/001-*` through `specs/021-*`) and Architecture Decision Records (`decisions/0001-*` through `decisions/0004-*`).
- Generated: No.
- Committed: Yes.

---

*Structure analysis: 2026-10-16*

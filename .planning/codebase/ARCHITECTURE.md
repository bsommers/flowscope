<!-- refreshed: 2026-10-16 -->
# Architecture

**Analysis Date:** 2026-10-16

## System Overview

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                       Entry Points & Interfaces                         │
├──────────────────────┬──────────────────────────┬───────────────────────┤
│   CLI Orchestrator   │   LSP 3.17 Stdio Daemon  │   AI/AST Remediation  │
│  `src/cli/mod.rs`    │    `src/lsp/mod.rs`      │ `src/remediation/`    │
└──────────┬───────────┴────────────┬─────────────┴───────────┬───────────┘
           │                        │                         │
           ▼                        ▼                         ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    Multi-Language Semantic IR Layer                     │
│  `src/ir/` (Python, JS/TS, Go Tree-Sitter → `SourceFile`, `Cfg`, `Dfg`) │
└──────────┬──────────────────────────────────────────────────┬───────────┘
           │                                                  │
           ▼                                                  ▼
┌────────────────────────────────────────┐   ┌────────────────────────────┐
│   Declarative Rules & API Contracts    │   │   Interprocedural Engine   │
│  `src/rules/` (`rules/*.yaml`, MITRE)  │──▶│  `src/engine/` (Naming,    │
│  `src/contracts/` (OpenAPI & `.proto`) │   │  Summary SCC/Fixpoint,     │
└────────────────────────────────────────┘   │  Taint Propagation, Invs)  │
                                             └────────┬───────────────────┘
                                                      │
                                                      ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    Output, Reporting & Persistence                      │
├──────────────────────┬──────────────────────────┬───────────────────────┤
│   SARIF v2.1.0       │   Multi-Format Reports   │   Summary Cache Store │
│  `src/sarif/`        │  `src/report/` (MD/HTML/ │  `src/engine/cache.rs`│
│                      │   PDF/Mermaid/ASCII/PR)  │  `.flowscope/*.json`  │
└──────────────────────┴──────────────────────────┴───────────────────────┘
```

## Component Responsibilities

| Component | Responsibility | File |
|-----------|----------------|------|
| Binary Entrypoint | Thin wrapper delegating process execution and exit codes to library root | `src/main.rs` |
| Library Root | Exposes public modules (`cli`, `git`, `ir`, `lsp`, `remediation`, `report`, `rules`) and `run()` | `src/lib.rs` |
| CLI Orchestrator | Parses flags, discovers files/rules/models/contracts, executes scan/fix/report/pr/lsp subcommands | `src/cli/mod.rs` |
| Git Sandbox | Clones remote Git URLs into ephemeral RAII temp directories and extracts git provenance | `src/git/mod.rs` |
| Semantic IR & Parsers | Translates Python, JS/TS, and Go ASTs via Tree-Sitter into language-agnostic `SourceFile` IR, `Cfg`, and `Dfg` | `src/ir/mod.rs` |
| Declarative Rule Loader | Loads CWE YAML rules, framework model packs, state/guard invariants, and MITRE CWE/CAPEC/ATT&CK mappings | `src/rules/loader.rs` |
| API Contract Parser | Parses OpenAPI (JSON/YAML) and gRPC Protobuf (`.proto`) specifications into `ApiContract` descriptors | `src/contracts/mod.rs` |
| Naming Environment | Resolves intra-file, cross-file, cross-module (`__init__.py` re-exports), and class hierarchy symbols | `src/engine/naming.rs` |
| Summary Fixpoint Engine | Computes per-function, per-CWE `FunctionSummary` records over call graphs to a monotonic fixed point with caching | `src/engine/summary.rs` |
| Taint Propagation Engine | Executes intraprocedural and summary-composed interprocedural dataflow walks, tracking fields, DTOs, and guards | `src/engine/propagate.rs` |
| Invariant Checker | Evaluates non-dataflow security invariants (missing auth guards, CSRF exemptions, hardcoded secrets, weak crypto) | `src/engine/invariants.rs` |
| Cross-Service & Task Linker | Bridges HTTP/gRPC client calls to service handlers (`services.rs`) and async task queues (`tasks.rs`) | `src/engine/services.rs` |
| Summary Cache | Persists `XxHash64`-keyed function summaries to `.flowscope/summary-cache.json` | `src/engine/cache.rs` |
| SARIF Serializer | Serializes `ScanRun` findings, `codeFlows`, `fixes`, `invocations`, and MITRE `taxonomies` into SARIF v2.1.0 | `src/sarif/serialize.rs` |
| Report & PR Renderer | Renders Markdown, standalone HTML dashboards, native PDFs, ASCII/Mermaid diagrams, benchmarks, and GitHub PRs | `src/report/mod.rs` |
| Remediation Coordinator | Extracts AST vulnerability context, queries pluggable LLM/AST providers, and verifies patches via in-memory re-scan | `src/remediation/mod.rs` |
| LSP Server | Implements synchronous JSON-RPC 2.0 over stdio for real-time IDE diagnostics and quick-fix code actions | `src/lsp/mod.rs` |

## Pattern Overview

**Overall:** Two-Pass Summary-Composed Interprocedural Pipeline over a Shared Language-Agnostic Intermediate Representation (IR).

**Key Characteristics:**
- **Strict IR Boundary (Principle I):** Tree-Sitter AST nodes never escape `src/ir/parser.rs`, `src/ir/javascript.rs`, or `src/ir/golang.rs`. All downstream analysis operates exclusively on `SourceFile`, `FunctionIr`, `Stmt`, and `Expr` (`src/ir/mod.rs`).
- **Two-Pass Whole-Scan Composition:** Pass 1 parses all target files with per-file error isolation. Pass 2 constructs a global `NamingEnvironment` and computes `FunctionSummary` records across the call graph until a monotonic fixed point is reached, then analyzes each function using composed summaries (`src/cli/mod.rs:417-509`).
- **Deterministic & Air-Gapped Core:** Core scanning, reporting, and LSP operations use deterministic `BTreeMap`/`BTreeSet` ordering, seeded `XxHash64` (`twox-hash`), and zero network calls. Network I/O is strictly isolated to optional CLI features (`src/git/mod.rs` for remote repo cloning and `src/remediation/provider/` for `--ai` patch synthesis).
- **Closed Taint State Machine:** Rules strictly categorize patterns into `Source`, `Propagator`, `Sanitizer`, `Sink`, and `Invariant` (`src/rules/model.rs`).

## Layers

**Interface & Orchestration Layer:**
- Purpose: Entry point routing for CLI commands (`scan`, `fix`, `init`, `model`, `diagram`, `report`, `coverage`, `compare`, `lsp`, `pr`) and JSON-RPC IDE integration.
- Location: `src/main.rs`, `src/lib.rs`, `src/cli/`, `src/lsp/`
- Contains: `clap` derive structs (`src/cli/args.rs`), subcommand handlers (`src/cli/mod.rs`, `src/cli/fix.rs`, `src/cli/pr.rs`), and LSP message framing (`src/lsp/protocol.rs`, `src/lsp/handler.rs`).
- Depends on: `src/ir/`, `src/engine/`, `src/rules/`, `src/contracts/`, `src/sarif/`, `src/report/`, `src/remediation/`, `src/git/`
- Used by: End users, CI/CD pipelines, GitHub Actions (`action.yml`), and VS Code / Cursor extension (`editors/cursor-vscode/`).

**Frontend & Intermediate Representation (IR) Layer:**
- Purpose: Parse source files from Python (`.py`), JavaScript/TypeScript (`.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`), and Go (`.go`) into a unified semantic IR, Control Flow Graph (`Cfg`), and Data Flow Graph (`Dfg`).
- Location: `src/ir/`
- Contains: `SourceFile`, `FunctionIr`, `Stmt`, `Expr`, `Binding` (`src/ir/mod.rs`), language lowers (`src/ir/parser.rs`, `src/ir/javascript.rs`, `src/ir/golang.rs`), `Cfg` builder (`src/ir/cfg.rs`), and `Dfg` path recorder (`src/ir/dfg.rs`).
- Depends on: `tree-sitter`, `tree-sitter-python`, `tree-sitter-javascript`, `tree-sitter-typescript`, `tree-sitter-go`, `petgraph`
- Used by: `src/engine/`, `src/cli/`, `src/lsp/`, `src/remediation/`

**Rules, Taxonomies & Contracts Layer:**
- Purpose: Load declarative YAML vulnerability rules, framework models, invariant rules, MITRE CWE/CAPEC/ATT&CK mappings, and cross-service OpenAPI/gRPC contracts.
- Location: `src/rules/`, `src/contracts/`, `rules/`
- Contains: `RuleSet`, `Pattern`, `FrameworkModel`, `InvariantRule` (`src/rules/model.rs`), YAML schema validator (`src/rules/schema.rs`), OpenAPI parser (`src/contracts/openapi.rs`), and Protobuf parser (`src/contracts/grpc.rs`).
- Depends on: `serde`, `serde_yaml`, `serde_json`, `tree-sitter-proto`
- Used by: `src/engine/`, `src/cli/`, `src/sarif/`, `src/report/`, `src/lsp/`

**Core Analysis Engine Layer:**
- Purpose: Resolve cross-file/cross-module/cross-service call targets, compute fixed-point interprocedural function summaries, propagate taint through statements/expressions/fields/DTOs, and check security invariants.
- Location: `src/engine/`
- Contains: `ScanRun`, `Finding`, `FunctionSummary` (`src/engine/model.rs`), `NamingEnvironment` & `ClassHierarchyIndex` (`src/engine/naming.rs`), fixed-point summary loop (`src/engine/summary.rs`), taint walk (`src/engine/propagate.rs`), invariant evaluator (`src/engine/invariants.rs`), RPC matchers (`src/engine/services.rs`), task queue matchers (`src/engine/tasks.rs`), and summary cache (`src/engine/cache.rs`).
- Depends on: `src/ir/`, `src/rules/`, `src/contracts/`, `petgraph`, `twox-hash`
- Used by: `src/cli/`, `src/lsp/`, `src/remediation/verify.rs`

**Reporting, Serialization & Remediation Layer:**
- Purpose: Format scan results into SARIF v2.1.0, Markdown, interactive HTML, binary PDF, Mermaid/ASCII diagrams, and verified code patches or GitHub Pull Requests.
- Location: `src/sarif/`, `src/report/`, `src/remediation/`
- Contains: SARIF schema models and serializer (`src/sarif/model.rs`, `src/sarif/serialize.rs`), report generators (`src/report/html.rs`, `src/report/pdf.rs`, `src/report/diagram.rs`, `src/report/coverage.rs`, `src/report/compare.rs`, `src/report/pr.rs`), and AI/AST patch synthesis (`src/remediation/context.rs`, `src/remediation/verify.rs`, `src/remediation/provider/`).
- Depends on: `src/engine/`, `src/rules/`, `src/ir/`, `serde_json`, `ureq` (remediation providers only)
- Used by: `src/cli/`

## Data Flow

### Primary Request Path (`flowscope scan <paths>`)

1. **CLI Dispatch & Sandbox Initialization:** `flowscope::run()` parses CLI arguments (`src/cli/mod.rs:120-171`). If the target is a remote Git URL, `git::clone_remote_repo()` clones it into a temporary directory guarded by `ClonedRepoSandbox` (`src/cli/mod.rs:313-333`).
2. **Contract & Rule Loading:** `contracts::parse_file()` parses any `--contract` files (`src/cli/mod.rs:340-350`). `rules::load_rules()`, `rules::load_attack_mappings()`, `rules::load_invariant_rules()`, and `rules::loader::discover_and_load_models()` build the active `RuleSet` (`src/cli/mod.rs:352-401`).
3. **Pass 1 — Source Discovery & AST-to-IR Lowering:** `collect_python_files()` recursively collects `.py`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, and `.go` files (`src/cli/mod.rs:942-985`). Each file is parsed via `ir::parser::parse_file()` into a `SourceFile`; unparseable files are isolated into `scan_run.errors` without aborting the scan (`src/cli/mod.rs:417-442`).
4. **Pass 2a — Naming & Index Construction:** `engine::naming::build()` constructs the cross-file/cross-module `NamingEnvironment` (`src/cli/mod.rs:447`). `FunctionIndex`, `ClassIndex`, `ClassHierarchyIndex`, and `ClassSchemaIndex` are built once across all `SourceFile`s (`src/cli/mod.rs:465-484`).
5. **Pass 2b — Fixed-Point Summary Computation:** `engine::summary::compute_summaries_with_budget()` loads `.flowscope/summary-cache.json` and iterates over all `(file, function, CWE)` tuples until `param_sink_paths`, `param_return_path`, `field_sink_paths`, and `field_mutation_paths` converge or hit `work_budget` (emitting a `CoverageGapFinding` on budget exhaustion) (`src/engine/summary.rs:67-340`).
6. **Pass 2c — Composed Function Analysis & Invariants:** For each file, `engine::invariants::check_invariants_for_file()` evaluates AST/route invariants (`src/cli/mod.rs:489`), and `engine::propagate::analyze_function_composed()` walks each `FunctionIr`, recording taint flows in a per-function `Dfg` and splicing callee summary paths across call sites (`src/cli/mod.rs:493-508`).
7. **Post-Processing & Suppression:** Findings are deduplicated by `(cwe_id, file, sink_line)` keeping the richest interprocedural path (`src/cli/mod.rs:512-529`), filtered against inline comments (`# flowscope: ignore`, `# noqa`, `# nosec`) (`src/cli/mod.rs:532-556`), and filtered against `--baseline` SARIF signatures (`src/cli/mod.rs:559-611`).
8. **Serialization & Output:** `sarif::to_sarif()` or `report::render_*()` serializes the `ScanRun` to stdout or `--output` (`src/cli/mod.rs:613-667`).

### Secondary Flow: AI/AST Remediation & Re-Verification (`flowscope fix`)

1. `cli::fix::run_ai_fix()` or `cli::fix::run_fix()` scans the target paths (or loads an existing SARIF file) to obtain `Finding`s (`src/cli/fix.rs`).
2. `remediation::context::extract_context()` extracts the vulnerable function span and taint trace (`src/remediation/context.rs`).
3. A `RemediationProvider` (`AnthropicProvider`, `OpenAiProvider`, `GeminiProvider`, `OllamaProvider`, or `MockProvider` in `src/remediation/provider/mod.rs`) synthesizes a candidate replacement snippet.
4. `remediation::verify::verify_patch()` splices the candidate snippet into the source file in memory, re-parses it via `ir::parser::parse_file()`, and re-runs `engine::propagate::analyze_function_composed()` and `engine::invariants::check_invariants_for_file()` to verify the target CWE is eliminated without introducing syntax errors or new vulnerabilities (`src/remediation/verify.rs:51-130`).

### Secondary Flow: LSP Live Diagnostics (`flowscope lsp`)

1. `lsp::run_server()` reads `Content-Length` framed JSON-RPC messages over stdin (`src/lsp/mod.rs:98-252`).
2. On `textDocument/didOpen` or `textDocument/didChange`, `LspHandler` parses the in-memory document text and runs the taint and invariant engines (`src/lsp/handler.rs`).
3. Findings are converted to LSP `Diagnostic` objects with `relatedInformation` steps mapped from `Finding.code_flow` and published via `textDocument/publishDiagnostics`, alongside `textDocument/codeAction` quick-fix replacements.

**State Management:**
- CLI invocations are stateless across processes except for the content-addressed optimization cache at `.flowscope/summary-cache.json` (`src/engine/cache.rs`).
- All analysis state (`NamingEnvironment`, `SummaryTable`, `FunctionIndex`, `ClassIndex`, `ClassHierarchyIndex`, `ClassSchemaIndex`, `ScanRun`) is owned as immutable or scoped stack data within the active scan pipeline.
- In LSP mode, `LspHandler` (`src/lsp/handler.rs`) maintains an in-memory map of open document URIs to their latest source text and diagnostics for the lifetime of the stdio session.

## Key Abstractions

**`SourceFile` / `FunctionIr` / `Stmt` / `Expr`:**
- Purpose: Language-agnostic intermediate representation of parsed source code, control flow, collection loops (`Stmt::ForEach`), destructuring (`Stmt::Destructure`), decorators, and class schemas.
- Examples: `src/ir/mod.rs`, `src/ir/parser.rs`, `src/ir/javascript.rs`, `src/ir/golang.rs`
- Pattern: Adapter / Lowering Pattern — language-specific Tree-Sitter CSTs are lowered immediately at parse time into a closed Rust enum hierarchy.

**`FunctionSummary` & `SummaryTable`:**
- Purpose: Captures how taint on a function's parameters or receiver fields (`self.*` / `this.*`) flows to internal sinks (`param_sink_paths`, `field_sink_paths`), return values (`param_return_path`), or receiver mutations (`field_mutation_paths`) for a specific CWE.
- Examples: `src/engine/model.rs`, `src/engine/summary.rs`, `src/engine/propagate.rs`
- Pattern: Compositional Dataflow Summary — computed to a monotonic fixed point and spliced into caller `Dfg` graphs at call sites.

**`Dfg` & `CodeFlowStep`:**
- Purpose: Directed graph (`petgraph::graph::DiGraph<DfgNode, ()>`) recording every taint propagation step and spliced cross-function path template during abstract interpretation.
- Examples: `src/ir/dfg.rs`, `src/engine/propagate.rs`
- Pattern: Provenance Graph — `Dfg::path_to()` reconstructs the exact ordered `Vec<CodeFlowStep>` emitted in SARIF `codeFlows`.

**`RuleSet` & `FrameworkModel`:**
- Purpose: Declarative specification of taint sources, propagators, sanitizers, sinks, route decorators, async task dispatches, and structural invariants.
- Examples: `src/rules/model.rs`, `src/rules/loader.rs`, `rules/python/cwe-089.yaml`, `rules/python/fastapi.yaml`
- Pattern: Data-Driven Policy — YAML rules are merged with dynamically discovered `.flowscope/*.yaml` model packs.

**`RemediationProvider` Trait:**
- Purpose: Uniform interface for generating vulnerability patches across multiple AI backends.
- Examples: `src/remediation/provider/mod.rs`, `src/remediation/provider/anthropic.rs`, `src/remediation/provider/openai.rs`
- Pattern: Strategy Pattern — `Box<dyn RemediationProvider>` selected via `--provider`.

## Entry Points

**CLI Binary (`flowscope`):**
- Location: `src/main.rs` → `src/lib.rs` → `src/cli/mod.rs:120` (`pub fn run() -> ExitCode`)
- Triggers: Invoked via command line, pre-commit hooks, GitHub Action (`action.yml`), or evaluation scripts (`eval/flowscope_runner.py`).
- Responsibilities: Parses `Cli` arguments, controls banner output, dispatches subcommands, and maps execution results to POSIX exit codes (`0` success, `1` findings/parse failure, `2` CLI/IO error).

**Programmatic CLI Runner (`run_with_args`):**
- Location: `src/cli/mod.rs:128` (`pub fn run_with_args<I, T>(args: I) -> i32`)
- Triggers: Invoked by integration and contract test suites (`tests/integration/*.rs`, `tests/contract/*.rs`).
- Responsibilities: Runs the full CLI pipeline in-process without spawning a child binary when testing argument handling and exit codes.

**LSP Daemon (`flowscope lsp`):**
- Location: `src/cli/mod.rs:284` → `src/lsp/mod.rs:98` (`pub fn run_server()`)
- Triggers: Spawned by IDE clients such as the VS Code / Cursor extension (`editors/cursor-vscode/src/extension.ts`).
- Responsibilities: Runs a blocking stdio JSON-RPC 2.0 loop servicing `initialize`, `textDocument/didOpen`, `textDocument/didChange`, `textDocument/didSave`, and `textDocument/codeAction`.

## Architectural Constraints

- **Threading:** Strictly single-threaded execution model across the Rust crate. No async runtime (`tokio`/`async-std`) or thread pool (`rayon`) is used; sub-25ms scan latency is achieved via compact IR data structures, once-per-scan index construction, and `XxHash64` summary caching.
- **Global State:** Almost zero mutable global state; the only module-level static is `SANDBOX_COUNTER: AtomicU64` in `src/git/mod.rs:9` used to generate unique temporary directory names for concurrent in-process tests.
- **Determinism & Ordering:** Output structures that affect SARIF emission or cache keys (`BTreeMap`, `BTreeSet`, sorted `callee_keys` in `src/engine/cache.rs:64-65`, and `XxHash64::with_seed(0)` in `src/engine/cache.rs:60`) must remain strictly deterministic so identical inputs produce byte-for-byte identical SARIF outputs.
- **Bounded Recursion & Fixpoint Guards:** All graph traversals and fixpoint loops must enforce explicit upper bounds: `DEFAULT_WORK_BUDGET = 100_000` (`src/engine/summary.rs:29`), `MAX_REEXPORT_DEPTH = 16` (`src/engine/naming.rs:23`), and `MAX_DTO_UNPACK_DEPTH = 8` (`src/engine/propagate.rs:155`).
- **Air-Gapped Core:** Core scanning (`src/ir/`, `src/engine/`, `src/rules/`, `src/sarif/`, `src/report/`, `src/lsp/`) must never perform network calls.

## Anti-Patterns

### Leaking Tree-Sitter Nodes Outside `src/ir/`

**What happens:** Matching raw Tree-Sitter node kinds or performing regex text scans inside `src/engine/` or `src/report/`.
**Why it's wrong:** Violates Principle I (Structural Matching Over Raw Text) and breaks polyglot support across Python, JS/TS, and Go.
**Do this instead:** Lower language-specific AST constructs into `Stmt`, `Expr`, `Binding`, `FunctionIr`, or `ClassSchemaIr` inside `src/ir/parser.rs`, `src/ir/javascript.rs`, and `src/ir/golang.rs`, then consume the shared IR in `src/engine/propagate.rs`.

### Recomputing Scan-Wide Indexes Inside Per-Function Walks

**What happens:** Linearly scanning `FunctionIndex` or `SourceFile` slices inside `analyze_for_cwe` or `collect_summary_facts`.
**Why it's wrong:** Multiplies O(total functions) across every `(function, CWE, fixpoint round)` iteration, violating the `<25ms` full-scan latency budget.
**Do this instead:** Build scan-wide lookup tables (`FunctionIndex`, `ClassIndex`, `ClassHierarchyIndex`, `ClassSchemaIndex`) once per scan in `src/cli/mod.rs:465-484` and `src/engine/summary.rs:75-96` and pass them by reference.

### Silent Skipping on Complexity Exhaustion

**What happens:** Silently dropping functions or returning empty summaries when fixed-point iteration exceeds the work budget.
**Why it's wrong:** Hides incomplete analysis from users and corrupts coverage visibility.
**Do this instead:** Emit a `CoverageGapFinding` into `ScanRun.coverage_gaps` (`src/engine/summary.rs:147-162`), which is serialized distinctly into SARIF `invocations[].toolExecutionNotifications` rather than conflated with vulnerability `results`.

## Error Handling

**Strategy:** Per-file fault isolation with graceful degradation and explicit SARIF notification reporting; no panics on user input.

**Patterns:**
- **Per-File Parse Isolation:** If `ir::parser::parse_file()` returns `Err(ParseError)` or file I/O fails, `src/cli/mod.rs:418-441` logs a warning to `stderr`, records a `ScanError` in `scan_run.errors` (serialized into SARIF `toolExecutionNotifications`), and continues scanning remaining files. Exit code `1` is returned if and only if *all* requested files fail to parse (`src/cli/mod.rs:673-676`).
- **Contract & Model Fault Tolerance:** Unparseable OpenAPI/gRPC contracts (`src/cli/mod.rs:341-349`) or corrupt summary caches (`src/engine/cache.rs`) log a warning or discard stale cache entries and fall back to safe defaults without aborting the scan.
- **Typed Error Structs:** Domain modules define lightweight error types (`ParseError` in `src/ir/parser.rs:20`, `ContractParseError` in `src/contracts/mod.rs:42`, `ValidationError` in `src/rules/schema.rs`, `VerifyRecallError` in `src/report/compare.rs`).

## Cross-Cutting Concerns

**Logging & Diagnostics:** Diagnostics, warnings, and the ASCII startup banner are written to `stderr` via `eprintln!` so `stdout` remains pure machine-parseable SARIF/Markdown/HTML/PDF output. Debug cache telemetry is gated behind `FLOWSCOPE_DEBUG_CACHE` (`src/cli/mod.rs:457`), and banner suppression uses `--no-banner` or `FLOWSCOPE_NO_BANNER` (`src/cli/mod.rs:122`).
**Validation:** Custom YAML framework models and rule packs are validated structurally and against CWE ID regexes in `src/rules/schema.rs` (`flowscope model validate`). AI-proposed code patches are validated via in-memory AST re-parsing and taint re-verification in `src/remediation/verify.rs`.
**Authentication:** Only used in optional network integrations: LLM providers read API keys from environment variables (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY` in `src/remediation/provider/`), and GitHub PR creation uses `GITHUB_TOKEN` or the `gh` CLI (`src/cli/pr.rs`).

---

*Architecture analysis: 2026-10-16*

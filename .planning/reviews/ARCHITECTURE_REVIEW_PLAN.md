# Architecture & Code Review Improvement Plan: Flowscope

> **Repository:** `bsommers/flowscope` (`/home/bill/src/flowscope`)  
> **Date:** `2026-10-16`  
> **Review Scope:** `Full Repository (v0.4.2 — 54 Rust modules, 26,601 LOC)`  
> **Reviewer:** `Antigravity / Gemini 4 Argon / SWE-Skills Code & Architecture Review`  
> **Architecture Health Score:** `A-` (Score: `91/100`)

---

## 1. Code Architecture

### 1.1 Executive Architectural Summary

Flowscope is a zero-build, sub-second interprocedural Static Application Security Testing (SAST) engine written in pure Rust (Edition 2024). It follows a **Layered Compiler & Fixed-Point Dataflow Pipeline** architecture governed by six strict constitutional principles (`AGENTS.md`):
1. **Structural Matching Over Raw Text** (Tree-sitter AST $\rightarrow$ Language-Agnostic Semantic IR).
2. **Zero-Build & Sub-Second Latency** (<15ms keystroke LSP latency, <25ms full scan latency).
3. **Closed Taint State Machine** (`Source`, `Propagator`, `Sanitizer`, `Sink`, `Invariant`).
4. **Air-Gapped Local Execution** (Zero telemetry; network strictly opt-in for `--ai` LLM providers or remote Git URL clones).
5. **100% SARIF Flow Fidelity** (Every finding carries a complete `codeFlows` source-to-sink trace).
6. **Continuous Multi-Dimensional Recall Verification** (`flowscope compare --verify-recall`).

The codebase is organized as a single library + binary crate (`src/lib.rs`, `src/main.rs`) partitioned into 10 domain modules:
- **Entrypoint & Orchestration Layer**: [`cli`](../src/cli/mod.rs), [`lsp`](../src/lsp/mod.rs), [`git`](../src/git/mod.rs)
- **Frontend & Contract Layer**: [`ir`](../src/ir/mod.rs), [`contracts`](../src/contracts/mod.rs), [`rules`](../src/rules/mod.rs)
- **Core Taint & Invariant Engine**: [`engine`](../src/engine/mod.rs) (`propagate`, `summary`, `naming`, `invariants`, `services`, `tasks`, `cache`)
- **Remediation & Verification Layer**: [`remediation`](../src/remediation/mod.rs) (`context`, `verify`, `interactive`, `provider`)
- **Reporting & Serialization Layer**: [`sarif`](../src/sarif/mod.rs), [`report`](../src/report/mod.rs) (`html`, `pdf`, `pr`, `compare`, `coverage`, `diagram`)

### 1.2 Current System Topology Diagram

```mermaid
flowchart TD
    subgraph Entrypoints ["Presentation & Entrypoint Layer"]
        CLI["CLI Dispatcher (`src/cli/mod.rs`)"]
        LSP["LSP 3.17 Daemon (`src/lsp/handler.rs`)"]
        GIT["Git Sandbox Cloner (`src/git/mod.rs`)"]
    end

    subgraph Frontends ["Frontend & Rule Ingestion Layer"]
        TS_PY["Python Parser (`src/ir/parser.rs`)"]
        TS_JS["JS/TS Parser (`src/ir/javascript.rs`)"]
        TS_GO["Go Parser (`src/ir/golang.rs`)"]
        CONTRACTS["OpenAPI / Protobuf (`src/contracts/mod.rs`)"]
        RULES["Rule & Model Loader (`src/rules/loader.rs`)"]
    end

    subgraph CoreEngine ["Interprocedural Taint & Invariant Engine"]
        IR["Shared Semantic IR (`src/ir/mod.rs` + `dfg.rs` + `cfg.rs`)"]
        NAMING["Naming & CHA Index (`src/engine/naming.rs`)"]
        SUMMARY["Fixed-Point Summary Engine (`src/engine/summary.rs`)"]
        PROP["Intraprocedural & Composed Propagator (`src/engine/propagate.rs`)"]
        INV["Structural Invariant Engine (`src/engine/invariants.rs`)"]
        CACHE["XxHash64 Summary Cache (`src/engine/cache.rs`)"]
    end

    subgraph Remediation ["Remediation & Verification Loop"]
        FIX["Static & AI Fix CLI (`src/cli/fix.rs`, `src/cli/pr.rs`)"]
        VERIFY["Sandbox Re-Verifier (`src/remediation/verify.rs`)"]
        LLM["Pluggable LLM Providers (`src/remediation/provider/mod.rs`)"]
    end

    subgraph Outputs ["Reporting & Serialization Layer"]
        SARIF["SARIF v2.1.0 Serializer (`src/sarif/serialize.rs`)"]
        REPORTS["HTML / PDF / Markdown / PR (`src/report/mod.rs`)"]
        BENCH["Recall & Benchmark Scorer (`src/report/compare.rs`)"]
    end

    CLI --> GIT
    CLI --> TS_PY & TS_JS & TS_GO
    CLI --> CONTRACTS & RULES
    LSP --> TS_PY & TS_JS & TS_GO
    TS_PY & TS_JS & TS_GO --> IR
    IR --> NAMING
    NAMING --> SUMMARY
    CONTRACTS & RULES --> SUMMARY
    SUMMARY <--> CACHE
    SUMMARY <--> PROP
    IR --> INV
    PROP & INV --> SARIF & REPORTS & FIX
    FIX --> VERIFY
    VERIFY --> LLM
    VERIFY --> PROP
    REPORTS --> BENCH
```

### 1.3 Target Architecture Blueprint

```mermaid
flowchart TD
    subgraph Entrypoints ["Unified Entrypoints"]
        CLI["CLI Commands (`scan`, `fix`, `pr`, `coverage`)"]
        LSP["Workspace-Aware LSP Daemon (`src/lsp/handler.rs`)"]
    end

    subgraph Pipeline ["Unified ScanOrchestrator (`src/engine/pipeline.rs`)"]
        CONFIG["ScanConfig (Rules, Models, Contracts, CacheDir, Budget)"]
        INDEX["ScanContext / WorldIndex (SourceFiles, FunctionIndex, ClassIndex, CHA, DTO Schemas)"]
    end

    subgraph Frontends ["Symmetric Polyglot Frontends"]
        PARSER["Tree-Sitter Dispatcher (`parse_source_files`)"]
        RULES["Embedded + Local Rule & Taxonomy Registry (`src/rules/mod.rs`)"]
    end

    subgraph CoreEngine ["Decomposed Taint & Invariant Core"]
        SUMMARY["SCC-Ordered Summary Solver (`src/engine/summary.rs`)"]
        PROP["Core AST/DFG Propagator (`src/engine/propagate/mod.rs`)"]
        RECEIVER["Receiver & CHA Resolver (`src/engine/propagate/receiver.rs`)"]
        SINKS["Sink & CWE Heuristics (`src/engine/propagate/sinks.rs`)"]
        INV["Invariant Checker (`src/engine/invariants.rs`)"]
    end

    subgraph Consumers ["Downstream Consumers"]
        REMED["Structured AST/JSON Remediation & Sandbox (`src/remediation/`)"]
        OUTPUT["SARIF / HTML / PDF / PR / Benchmark Gate (`src/report/`)"]
    end

    CLI & LSP --> CONFIG
    CONFIG --> PARSER & RULES
    PARSER & RULES --> INDEX
    INDEX --> SUMMARY & INV
    SUMMARY --> PROP
    PROP --> RECEIVER & SINKS
    PROP & INV --> REMED & OUTPUT
```

### 1.4 Architectural Debt & Trade-off Analysis

- **Intentional Trade-offs**:
  - **Single-Pass Unrolled Loop Lowering (`Stmt::ForEach`)**: Comprehensions, `.map()`/`.filter()`/`.forEach()`, and Go `for ... range` loops are lowered at parse time into a single synthetic iteration (`src/ir/mod.rs:250-264`), trading loop-iteration fixed points for guaranteed sub-25ms scan latency.
  - **Name-Based Structural CHA (`ClassHierarchyIndex`)**: Interface satisfaction in Go (`src/engine/naming.rs:145-179`) matches method names without full parameter type-checking, achieving high recall without requiring a full Go type-checker or compiler invocation.
  - **Debug-Formatted AST Cache Hashing**: [`cache::compute_key`](../src/engine/cache.rs#L54-L71) hashes `format!("{func:?}")` with `XxHash64` (`seed = 0`) to guarantee deterministic, compiler-version-independent cache keys without retaining raw source byte buffers in `FunctionIr`.
- **Accidental Complexity**:
  - **4x Duplicated Scan Pipeline Orchestration**: The multi-step scan ceremony (rule loading, invariant loading, model discovery, file collection, parsing, `NamingEnvironment`, `compute_summaries_with_budget`, `FunctionIndex`, `ClassIndex`, `ClassHierarchyIndex`, `ClassSchemaIndex`, `check_invariants_for_file`, and `analyze_function_composed`) is copy-pasted across [`src/cli/mod.rs`](../src/cli/mod.rs#L352-L510), [`src/cli/fix.rs`](../src/cli/fix.rs#L350-L437), [`src/remediation/context.rs`](../src/remediation/context.rs#L191-L283), and [`src/lsp/handler.rs`](../src/lsp/handler.rs#L86-L144), with subtle behavioral drift between each copy.
  - **11-Argument Function Signatures (`#[allow(clippy::too_many_arguments)]`)**: [`analyze_function_composed`](../src/engine/propagate.rs#L227-L238), [`collect_summary_facts`](../src/engine/propagate.rs#L268-L280), and [`analyze_for_cwe`](../src/engine/propagate.rs#L298-L310) thread 11 positional parameters instead of encapsulating read-only scan indices into a `ScanIndex` / `AnalysisEnv` struct.
  - **Dual Taxonomy Sources of Truth**: MITRE CWE/CAPEC/ATT&CK/ATLAS mappings are defined declaratively in `rules/mappings/mitre.json` (used by `src/sarif/serialize.rs` and `src/report/mod.rs`), but hardcoded again as large Rust `match` tables in [`src/report/pr.rs`](../src/report/pr.rs#L70-L320) and [`src/report/mod.rs`](../src/report/mod.rs#L49-L84).
- **Scalability Bottlenecks**:
  - **Unordered Fixed-Point Iteration Over All Functions**: [`compute_summaries_with_budget`](../src/engine/summary.rs#L141-L166) imports `petgraph::algo::tarjan_scc` (`src/engine/summary.rs:10`) only for dead code `extract_calls` at the bottom of the file, while the main fixed-point loop iterates over `all_functions` in flat file order across all 9 `IN_SCOPE_CWES` instead of bottom-up topological SCC order.
  - **LSP Shared `/tmp` Summary Cache Contention**: [`LspHandler::analyze_text`](../src/lsp/handler.rs#L115-L122) passes `&PathBuf::from("/tmp")` as `cache_dir` on every keystroke/document update, causing every LSP analysis to read and rewrite `/tmp/summary-cache.json` on disk.

---

## 2. Code Module & Component Review (Intra-Module)

### 2.1 Component Scorecard

| Component / Module | Responsibility / Role | Cohesion | Complexity | Test Coverage | Health Grade |
| :--- | :--- | :---: | :---: | :---: | :---: |
| [`src/ir/`](../src/ir/mod.rs) (`parser.rs`, `javascript.rs`, `golang.rs`, `dfg.rs`, `cfg.rs`) | Polyglot Tree-sitter AST $\rightarrow$ shared semantic IR lowering | High | High | High | **A-** |
| [`src/engine/propagate.rs`](../src/engine/propagate.rs) | Intraprocedural taint state machine, DFG construction, summary & CHA composition | Medium | Very High (2,438 LOC) | High | **B** |
| [`src/engine/summary.rs`](../src/engine/summary.rs) & [`cache.rs`](../src/engine/cache.rs) | Fixed-point interprocedural summary solver & XxHash64 persistence | High | Medium | High | **A-** |
| [`src/engine/naming.rs`](../src/engine/naming.rs) | Cross-file/module import resolution & Class Hierarchy Analysis (CHA) | High | Medium | High | **A** |
| [`src/engine/invariants.rs`](../src/engine/invariants.rs) | Route auth guards (CWE-862/287), CSRF exemptions (CWE-352), secrets (CWE-798), weak crypto (CWE-327) | High | Medium (1,021 LOC) | High | **A-** |
| [`src/rules/`](../src/rules/mod.rs) (`loader.rs`, `model.rs`, `schema.rs`) | YAML rule/invariant/framework-model loading & validation | High | Low | High | **A** |
| [`src/contracts/`](../src/contracts/mod.rs) (`openapi.rs`, `grpc.rs`) | OpenAPI JSON/YAML & Protobuf v2/v3 contract parsing | High | Low | High | **A** |
| [`src/cli/`](../src/cli/mod.rs) (`mod.rs`, `args.rs`, `fix.rs`, `pr.rs`, `model.rs`, `init.rs`) | CLI command dispatch, file walking, deduplication, baseline & inline suppressions | Medium | High | High | **B+** |
| [`src/remediation/`](../src/remediation/mod.rs) (`context.rs`, `verify.rs`, `interactive.rs`, `provider/`) | Context slicing, sandbox re-verification loop, LLM providers | High | Medium | High | **B+** |
| [`src/lsp/`](../src/lsp/mod.rs) (`mod.rs`, `handler.rs`, `protocol.rs`) | JSON-RPC 2.0 stdio transport & LSP 3.17 real-time diagnostics/code actions | High | Low | Medium | **B** |
| [`src/report/`](../src/report/mod.rs) & [`src/sarif/`](../src/sarif/mod.rs) | SARIF v2.1.0, HTML dashboard, zero-dep PDF, Mermaid/ASCII diagrams, PR generator, benchmark scorer | High | High | High | **A-** |

### 2.2 Component Deep Dive & Findings

#### Component: [`src/engine/propagate.rs`](../src/engine/propagate.rs) (2,438 lines)
- **Single Responsibility Principle (SRP)**: Handles 6 distinct responsibilities in a single 2,438-line file:
  1. Whole-scan class & DTO schema indexing (`build_class_index`, `build_class_schema_index`, `collect_dto_field_names` at lines 79-187).
  2. Receiver field mutation & CHA dispatch chaining (`receiver_field_name`, `collect_receiver_field_names`, `maybe_chain_receiver_call`, `chain_receiver_method_call` at lines 565-999).
  3. Statement & branch guard walker (`walk_block`, `bind_pattern`, `extract_sanitized_var_from_cond`, `walk_if` at lines 1001-1654).
  4. CWE-specific heuristics (`is_cwe_434_upload_open`, `sink_is_list_repetition`, `is_scalar_neutralizing_call`, CLI `argparse` flag tracking at lines 1656-1806).
  5. Expression taint evaluator (`eval_taint` at lines 1808-2055).
  6. Sink & call composition resolver (`walk_specialized_block`, `check_sinks_in_expr`, `resolve_call` at lines 2057-2438).
- **Type Safety & Data Validation**: Strong internal typing (`TaintValue`, `SinkHit`, `ReturnHit`), but `Ctx` and `analyze_for_cwe` carry 11 parameters with `#[allow(clippy::too_many_arguments)]`.
- **Identified Code Smells & Hotspots**:
  - [`src/engine/propagate.rs:227-315`](../src/engine/propagate.rs#L227-L315): Triple 11-parameter fan-out (`analyze_function_composed` $\rightarrow$ `collect_summary_facts` $\rightarrow$ `analyze_for_cwe`).
  - [`src/engine/propagate.rs:640-780`](../src/engine/propagate.rs#L640-L780): `resolve_class_method` and `chain_receiver_method_call` only resolve classes within `ctx.file` (same-file scope limit), missing cross-file class instantiations even when `NamingEnvironment` has already resolved the imported class name.

#### Component: [`src/ir/`](../src/ir/mod.rs) (`parser.rs`, `javascript.rs`, `golang.rs`)
- **Single Responsibility Principle (SRP)**: Cleanly isolates `tree-sitter` node traversal from the rest of the crate; no `tree_sitter::Node` leaks outside `src/ir/` and `src/contracts/grpc.rs` (Principle I).
- **Error Handling & Resilience**:
  - **Asymmetric Syntax Error Gate**: [`src/ir/parser.rs:50-57`](../src/ir/parser.rs#L50-L57) checks `if root.has_error() { return Err(ParseError { message: "syntax error".into() }); }` for Python, whereas [`src/ir/javascript.rs`](../src/ir/javascript.rs) and [`src/ir/golang.rs`](../src/ir/golang.rs) do **not** check `root.has_error()`. As documented in [`src/remediation/verify.rs:397-400`](../src/remediation/verify.rs#L397-L400), this means `check_syntax` during AI remediation cannot reject syntactically broken JS/TS or Go patches!
  - **Duplicate Comment Suppression Scanners**: `extract_comment_suppressions` is implemented independently in [`src/ir/parser.rs:129-197`](../src/ir/parser.rs#L129-L197) (`#` comments), [`src/ir/javascript.rs`](../src/ir/javascript.rs) (`//` comments), and [`src/ir/golang.rs`](../src/ir/golang.rs) (`//` comments) with near-identical parsing logic for `flowscope: ignore[...]`, `noqa`, and `nosec`.

#### Component: [`src/lsp/handler.rs`](../src/lsp/handler.rs)
- **State & Concurrency**: Single-threaded in-memory `HashMap<String, DocumentState>`.
- **Identified Code Smells & Hotspots**:
  - [`src/lsp/handler.rs:28`](../src/lsp/handler.rs#L28): Defaults `rules_dir` to `rules/python` (`let rules_dir = rules_path.unwrap_or_else(|| Path::new("rules/python"));`), meaning when editing `.js`, `.ts`, or `.go` files in an IDE without passing `--models-dir`, the LSP only loads Python rules unless `rules/` root is passed.
  - [`src/lsp/handler.rs:93`](../src/lsp/handler.rs#L93): `let parsed_files = vec![source_file.clone()];` analyzes only the single open document rather than all open/workspace documents in `self.documents`, preventing cross-file taint diagnostics in the IDE.
  - [`src/lsp/handler.rs:119`](../src/lsp/handler.rs#L119): Hardcodes `&PathBuf::from("/tmp")` as the summary cache directory, causing disk I/O to `/tmp/summary-cache.json` on every keystroke and risking multi-user permission collisions on shared POSIX systems.
  - [`src/lsp/handler.rs:203-214`](../src/lsp/handler.rs#L203-L214): `code_actions` checks `is_js` for `//` vs `#` comments, omitting `.go` files (so Go files receive `# flowscope: ignore[...]` instead of `// flowscope: ignore[...]`).

#### Component: [`src/remediation/`](../src/remediation/mod.rs) & [`src/cli/fix.rs`](../src/cli/fix.rs)
- **Error Handling & Resilience**:
  - [`src/remediation/provider/mod.rs:82-89`](../src/remediation/provider/mod.rs#L82-L89): All four live LLM providers (`anthropic.rs`, `openai.rs`, `gemini.rs`, `ollama.rs`) send raw HTTP requests via `ureq` and then unconditionally return `Err(unparsed_response_error(...))` because structured JSON response parsing into `Vec<FilePatchCandidate>` has not been wired up yet.
  - [`src/cli/fix.rs:509-659`](../src/cli/fix.rs#L509-L659): Static template remediation (`create_proposal_for_finding`) uses raw string `.contains("os.system(")` and Python-specific imports (`import shlex`, `import html`, `import os`, `@permission_required`) regardless of whether the target file is Python, JavaScript/TypeScript, or Go, and its fallback branch (`_ =>`) merely appends a comment `# remediated: {cwe_id}` without fixing the code.
  - [`src/remediation/verify.rs:363-391`](../src/remediation/verify.rs#L363-L391): `write_sandbox` flattens `target_files` to bare `file_name()` in the temp directory. For multi-file findings that use relative package imports (`from pkg.sub import helper`), flattening breaks directory hierarchy so the baseline cross-file finding fails to reproduce in the sandbox (`VerificationFailed` at line 96).

---

## 3. Code Inter-Module Review (Cross-Component)

### 3.1 Inter-Module Dependency Matrix

```mermaid
flowchart LR
    CLI["cli"] --> CONTRACTS["contracts"]
    CLI --> ENGINE["engine"]
    CLI --> GIT["git"]
    CLI --> IR["ir"]
    CLI --> LSP["lsp"]
    CLI --> REMED["remediation"]
    CLI --> REPORT["report"]
    CLI --> RULES["rules"]
    CLI --> SARIF["sarif"]

    LSP --> ENGINE
    LSP --> IR
    LSP --> RULES

    REMED --> CLI
    REMED --> ENGINE
    REMED --> IR
    REMED --> RULES

    REPORT --> ENGINE
    REPORT --> IR
    REPORT --> RULES
    REPORT --> SARIF

    SARIF --> ENGINE
    SARIF --> RULES

    ENGINE --> CONTRACTS
    ENGINE --> IR
    ENGINE --> RULES
```

### 3.2 Coupling & Cohesion Assessment
- **Afferent (Incoming) Coupling**:
  - `ir` (depended on by `engine`, `cli`, `lsp`, `remediation`, `report`) — 5 incoming module dependents.
  - `rules` (depended on by `engine`, `cli`, `lsp`, `remediation`, `report`, `sarif`) — 6 incoming module dependents.
  - `engine` (depended on by `cli`, `lsp`, `remediation`, `report`, `sarif`) — 5 incoming module dependents.
- **Efferent (Outgoing) Coupling**:
  - `cli` depends on all 9 other top-level modules (`contracts`, `engine`, `git`, `ir`, `lsp`, `remediation`, `report`, `rules`, `sarif`), acting as both CLI argument parser and scan pipeline orchestrator.
- **Circular Dependencies**:
  - **1 Cyclic Module Dependency Detected (`cli` $\leftrightarrow$ `remediation`)**:
    - `cli::fix` imports `crate::remediation::{context, interactive, provider, verify}` (`src/cli/fix.rs:170-325`).
    - `remediation::context::scan_paths` reaches back up into `crate::cli::compute_package_roots` and `crate::cli::collect_python_files` (`src/remediation/context.rs:205, 214`).
    - Moving `compute_package_roots` and `collect_source_files` (renamed from the legacy `collect_python_files`) into `src/engine/` or `src/ir/` eliminates this cycle completely.

### 3.3 Interface & Boundary Integrity
- **Contract Strictness**:
  - `SourceFile`, `FunctionIr`, `RuleSet`, `Finding`, and `ScanRun` are well-structured, strongly typed domain structs.
  - However, `rules::loader::IN_SCOPE_CWES` (`src/rules/loader.rs:16-26`) is a hardcoded 9-element array (`["CWE-020", "CWE-022", "CWE-078", "CWE-079", "CWE-089", "CWE-094", "CWE-434", "CWE-502", "CWE-918"]`), while `rules/` and framework model packs also define rules for `CWE-601` (Open Redirect), `CWE-327` (Broken Crypto), `CWE-352` (CSRF), `CWE-798` (Hardcoded Secrets), `CWE-862` / `CWE-287` (Missing Auth). Because `propagate::analyze_function_composed` and `summary::compute_summaries_with_budget` loop strictly over `IN_SCOPE_CWES`, any custom model pack or rule file introducing a new taint CWE (such as `CWE-601` or `CWE-090` or `CWE-611` or `CWE-943`) is either rejected by `load_rules` or ignored during taint propagation unless it is added to `IN_SCOPE_CWES`!
- **Leaky Abstractions**:
  - `collect_python_files` (`src/cli/mod.rs:1041`) actually collects `.py`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, and `.go` files (`is_supported_source_file` at line 1049), leaking Phase 1's Python-only naming into polyglot callers.
  - `remediation::context::scan_paths` and `cli::fix::generate_proposals_from_scan` omit the post-scan **deduplication** and **inline comment suppression** passes (`# flowscope: ignore`) that `cli::run_scan` performs at `src/cli/mod.rs:511-556`. Consequently, `flowscope fix` and `flowscope pr` will attempt to remediate findings that the user explicitly suppressed with `# flowscope: ignore`!

---

## 4. Recommended Improvements (Prioritized Roadmap)

### Phase P0: Critical Architectural & Correctness Fixes
> **Focus**: Broken feature paths, cyclic dependencies, pipeline behavioral drift, and polyglot syntax validation gates.

- [ ] **P0.1: Extract Unified `ScanPipeline` & Break `cli` $\leftrightarrow$ `remediation` Cycle**
  - **Location**: [`src/cli/mod.rs:352-556`](../src/cli/mod.rs#L352-L556), [`src/cli/fix.rs:350-437`](../src/cli/fix.rs#L350-L437), [`src/remediation/context.rs:191-283`](../src/remediation/context.rs#L191-L283), [`src/lsp/handler.rs:86-144`](../src/lsp/handler.rs#L86-L144)
  - **Problem**: The scan orchestration pipeline is duplicated 4 times. `remediation::context::scan_paths` and `cli::fix::generate_proposals_from_scan` skip finding deduplication and `# flowscope: ignore` inline comment suppression, and `remediation` imports `cli::collect_python_files`.
  - **Proposed Solution**: Extract a unified `engine::pipeline::execute_scan(config: &ScanConfig) -> ScanRun` that encapsulates file discovery (`collect_source_files`), parsing, index construction (`WorldIndex`), summary computation, taint propagation, invariant checking, deduplication, and inline comment suppression.
  - **Estimated Effort**: *Medium*

- [ ] **P0.2: Enforce Tree-Sitter Syntax Error Gate in JS/TS and Go Frontends for AI Verification**
  - **Location**: [`src/ir/javascript.rs`](../src/ir/javascript.rs), [`src/ir/golang.rs`](../src/ir/golang.rs), [`src/remediation/verify.rs:397-407`](../src/remediation/verify.rs#L397-L407)
  - **Problem**: `check_syntax` in `remediation::verify` relies on the parser returning `Err(ParseError)` when an LLM emits invalid syntax. Only Python checks `root.has_error()`; JS/TS and Go silently accept malformed syntax trees and drop broken nodes, risking false `VerifiedResolved` verdicts on broken JS/TS/Go patches, and `check_syntax` doesn't dispatch `"go"` to `parse_golang_file` directly (it falls through `_ => parse_file`, which does dispatch `"go"`, but `parse_golang_file` never checks `root.has_error()`).
  - **Proposed Solution**: Add `if root.has_error() { return Err(ParseError { message: "syntax error".to_string() }); }` (or an explicit `check_syntax_strict` entry point in `src/ir/parser.rs`) across Python, JS/TS, and Go parsers.
  - **Estimated Effort**: *Small*

- [ ] **P0.3: Implement Structured JSON Patch Parsing for Live LLM Providers**
  - **Location**: [`src/remediation/provider/mod.rs:82-89`](../src/remediation/provider/mod.rs#L82-L89), [`anthropic.rs`](../src/remediation/provider/anthropic.rs), [`openai.rs`](../src/remediation/provider/openai.rs), [`gemini.rs`](../src/remediation/provider/gemini.rs), [`ollama.rs`](../src/remediation/provider/ollama.rs)
  - **Problem**: All four network LLM providers (`AnthropicProvider`, `OpenAiProvider`, `GeminiProvider`, `OllamaProvider`) make real HTTP requests and then fail unconditionally with `unparsed_response_error`.
  - **Proposed Solution**: Implement a shared `parse_llm_patch_response(provider_name: &str, raw_json: &str) -> Result<LlmPatchResponse, String>` in `src/remediation/provider/mod.rs` that extracts the assistant message content (handling Markdown JSON code fences) and deserializes `LlmPatchResponse` (`explanation` + `patches: Vec<FilePatchCandidate>`).
  - **Estimated Effort**: *Medium*

- [ ] **P0.4: Fix LSP Polyglot Rule Loading, Go Code Actions, and `/tmp` Cache Contention**
  - **Location**: [`src/lsp/handler.rs:27-50`](../src/lsp/handler.rs#L27-L50), [`src/lsp/handler.rs:115-122`](../src/lsp/handler.rs#L115-L122), [`src/lsp/handler.rs:200-245`](../src/lsp/handler.rs#L200-L245)
  - **Problem**:
    1. `LspHandler::new(None)` loads only `rules/python`, missing JS/TS and Go rules when `rules/` exists.
    2. `LspHandler::analyze_text` writes `summary-cache.json` directly into `/tmp` on every keystroke.
    3. `LspHandler::code_actions` emits `# flowscope: ignore` for `.go` files instead of `// flowscope: ignore`.
  - **Proposed Solution**: Load all language subdirectories (`rules/`) by default in `LspHandler::new`, use an in-memory cache or process-scoped `tempfile::TempDir` for LSP summaries, and include `.go` in `uses_slash_comments`.
  - **Estimated Effort**: *Small*

---

### Phase P1: High-Impact Modular Refactoring
> **Focus**: Decoupling god modules, introducing `WorldIndex` / `ScanContext`, and dynamic CWE discovery.

- [ ] **P1.1: Bundle 11-Argument Engine Context into `WorldIndex` & Split `src/engine/propagate.rs`**
  - **Location**: [`src/engine/propagate.rs`](../src/engine/propagate.rs) (2,438 LOC)
  - **Problem**: `propagate.rs` is a 2,438-line monolith and threads 11 arguments through `analyze_function_composed`, `collect_summary_facts`, and `analyze_for_cwe`.
  - **Proposed Solution**:
    1. Introduce `pub struct WorldIndex<'a>` holding `function_index`, `summaries`, `naming_env`, `contracts`, `class_index`, `class_hierarchy`, and `class_schemas`.
    2. Split `src/engine/propagate.rs` into focused submodules:
       - `src/engine/propagate/mod.rs` (public entry points & `WorldIndex`)
       - `src/engine/propagate/schema.rs` (`ClassIndex`, `ClassSchemaIndex`, DTO unpacking)
       - `src/engine/propagate/receiver.rs` (receiver field tracking & CHA method chaining)
       - `src/engine/propagate/walker.rs` (`walk_block`, `walk_if`, `bind_pattern`, `eval_taint`)
       - `src/engine/propagate/sinks.rs` (`check_sinks_in_expr`, `resolve_call`, CWE-specific sink guards)
  - **Code Transformation Example**:
```rust
// ❌ BEFORE: 11 positional arguments across engine entrypoints (src/engine/propagate.rs:227)
#[allow(clippy::too_many_arguments)]
pub fn analyze_function_composed(
    file: &Path,
    func: &FunctionIr,
    rules: &RuleSet,
    function_index: Option<&FunctionIndex>,
    summaries: Option<&SummaryTable>,
    naming_env: Option<&NamingEnvironment>,
    contracts: Option<&[ApiContract]>,
    class_index: Option<&ClassIndex>,
    class_hierarchy: Option<&ClassHierarchyIndex>,
    class_schemas: Option<&ClassSchemaIndex>,
) -> Vec<Finding> { ... }

// ✅ AFTER: Cohesive WorldIndex struct with builder from &[SourceFile]
#[derive(Default)]
pub struct WorldIndex<'a> {
    pub function_index: Option<&'a FunctionIndex<'a>>,
    pub summaries: Option<&'a SummaryTable>,
    pub naming_env: Option<&'a NamingEnvironment>,
    pub contracts: Option<&'a [ApiContract]>,
    pub class_index: Option<&'a ClassIndex>,
    pub class_hierarchy: Option<&'a ClassHierarchyIndex>,
    pub class_schemas: Option<&'a ClassSchemaIndex>,
}

pub fn analyze_function_composed(
    file: &Path,
    func: &FunctionIr,
    rules: &RuleSet,
    world: &WorldIndex<'_>,
) -> Vec<Finding> { ... }
```

- [ ] **P1.2: Replace Hardcoded `IN_SCOPE_CWES` Loop with RuleSet-Driven Active CWE Set**
  - **Location**: [`src/rules/loader.rs:16-26`](../src/rules/loader.rs#L16-L26), [`src/engine/propagate.rs:240`](../src/engine/propagate.rs#L240), [`src/engine/summary.rs:128`](../src/engine/summary.rs#L128)
  - **Problem**: `propagate.rs` and `summary.rs` iterate over the static constant `IN_SCOPE_CWES` (9 CWEs), preventing custom framework model packs (`--models`) from introducing new taint-tracked CWEs (e.g., `CWE-601`, `CWE-090`, `CWE-611`, `CWE-943`) without modifying Rust source code.
  - **Proposed Solution**: Add `RuleSet::active_taint_cwes(&self) -> BTreeSet<&str>` derived dynamically from loaded `DetectionRule`s, while validating CWE format via `schema::is_valid_cwe_id`.
  - **Estimated Effort**: *Small*

- [ ] **P1.3: Use Topological SCC Ordering in `compute_summaries_with_budget`**
  - **Location**: [`src/engine/summary.rs:128-265`](../src/engine/summary.rs#L128-L265)
  - **Problem**: `tarjan_scc` is imported in `src/engine/summary.rs:10` and used only in `#[allow(dead_code)] fn sccs()` at the bottom of the file, while `compute_summaries_with_budget` iterates over `all_functions` in arbitrary file order for every CWE.
  - **Proposed Solution**: Condense the whole-scan call graph into Strongly Connected Components via `tarjan_scc` (which `petgraph` returns in reverse topological order — callees before callers) and iterate each SCC to fixed-point once. Non-recursive call chains converge in 1 pass per function instead of `depth` passes.
  - **Estimated Effort**: *Medium*

---

### Phase P2: Maintainability, DRY Consolidation & Polyglot Parity
> **Focus**: Eliminating duplicated logic across parsers, taxonomy tables, and sandboxes.

- [ ] **P2.1: Unify Comment Suppression Extraction Across Python, JS/TS, and Go**
  - **Location**: [`src/ir/parser.rs:129-197`](../src/ir/parser.rs#L129-L197), [`src/ir/javascript.rs`](../src/ir/javascript.rs), [`src/ir/golang.rs`](../src/ir/golang.rs)
  - **Problem**: Comment suppression parsing (`flowscope: ignore[...]`, `noqa`, `nosec`) is triplicated across all three language parsers.
  - **Proposed Solution**: Extract `pub fn extract_comment_suppressions(source: &str, comment_prefix: &str) -> HashMap<usize, Vec<String>>` into `src/ir/mod.rs`.

- [ ] **P2.2: Consolidate Hardcoded Taxonomy Lookup Tables in `src/report/pr.rs` with `rules/mappings/mitre.json`**
  - **Location**: [`src/report/pr.rs:70-320`](../src/report/pr.rs#L70-L320), `rules/mappings/mitre.json`
  - **Problem**: `src/report/pr.rs` maintains parallel `match cwe_id` tables for CAPEC, ATT&CK, ATLAS, and OWASP citations that can drift from `rules/mappings/mitre.json`.
  - **Proposed Solution**: Unify taxonomy metadata resolution in `src/rules/model.rs` backed by `mitre.json` with a compile-time `include_str!("../../rules/mappings/mitre.json")` fallback.

- [ ] **P2.3: Preserve Relative Paths in `remediation::verify::write_sandbox`**
  - **Location**: [`src/remediation/verify.rs:363-391`](../src/remediation/verify.rs#L363-L391)
  - **Problem**: Flattening sandbox files to `file_name()` breaks multi-file package imports (`from pkg.sub import fn`) during baseline and post-patch verification scans, and errors out if two files in a trace share a basename (e.g., `views.py` or `index.ts`).
  - **Proposed Solution**: Sanitize relative paths (rejecting `Component::ParentDir` / `Component::RootDir`) and preserve relative subdirectory structure inside `temp_sandbox`.

---

### Phase P3: Future-Proofing & Extensibility
> **Focus**: Location-independent binary distribution, cross-file CHA/receiver tracking, and workspace-wide LSP.

- [ ] **P3.1: Embed Default Rule Packs & Taxonomies via `include_dir!` or Build Script**
  - **Location**: [`src/cli/mod.rs:33-106`](../src/cli/mod.rs#L33-L106), [`src/rules/loader.rs`](../src/rules/loader.rs)
  - **Problem**: When `flowscope` is installed via `cargo install --path .` or copied to `/usr/local/bin/flowscope` and run outside the repository checkout without `FLOWSCOPE_RULES_DIR`, `default_rules_dir()` falls back to a relative `"rules/python"` path that does not exist in arbitrary user directories.
  - **Proposed Solution**: Embed the built-in `rules/` YAML and `mitre.json` assets into the binary at compile time as a fallback when no on-disk `rules/` directory or `FLOWSCOPE_RULES_DIR` override is present.

- [ ] **P3.2: Extend Class Hierarchy Analysis (`ClassHierarchyIndex`) Across File Boundaries**
  - **Location**: [`src/engine/naming.rs:97-185`](../src/engine/naming.rs#L97-L185), [`src/engine/propagate.rs:640-780`](../src/engine/propagate.rs#L640-L780)
  - **Problem**: `ClassIndex`, `ClassHierarchyIndex`, and `ClassSchemaIndex` are keyed per `PathBuf` (same-file only). When a handler imports a DTO or interface implementation from another module (`from models import UserDTO`), field-sensitive receiver tracking and DTO unpacking do not cross the file boundary.
  - **Proposed Solution**: Use `NamingEnvironment` to resolve imported class/interface/DTO symbols back to their defining `(PathBuf, String)` key in `ClassIndex` / `ClassSchemaIndex`.

---

## 5. Security & Robustness Recommendations

### 5.1 Attack Surface & Input Validation Audit
- **Boundary Validation & Command Execution (`src/git/mod.rs`, `src/report/pr.rs`)**:
  - [`src/git/mod.rs:76-127`](../src/git/mod.rs#L76-L127): Invokes `Command::new("git").arg("clone")...` using `Command::arg` (never `sh -c`), preventing shell metacharacter injection. However, a user-supplied `url` or `git_ref` starting with `-` (e.g., `--upload-pack=...`) could be interpreted by `git clone` / `git checkout` as a flag. **Recommendation**: Pass `"--"` before positional `url` and `temp_dir` arguments in `git clone` and `git checkout`, and validate that `subpath` does not contain `..` (`Component::ParentDir`) before `temp_dir.join(sp)` at line 146.
  - [`src/report/pr.rs`](../src/report/pr.rs): Shell script generation (`generate_gh_script`) properly quotes arguments, and `execute_git_dispatch` uses `std::process::Command` argument arrays.
- **Secrets Handling (`src/remediation/provider/mod.rs`)**:
  - [`redact_secrets`](../src/remediation/provider/mod.rs#L64-L72) strips API keys ($\ge 8$ chars) from `ureq` transport/status error strings before returning them, preventing accidental leakage of `GEMINI_API_KEY` (passed as `?key=` query param) into stderr or CI logs.
- **Sandbox Isolation (`src/remediation/verify.rs`)**:
  - `write_sandbox` writes strictly into a `tempfile::TempDir` and passes `Some(temp_sandbox.path())` as `cache_dir` so unverified LLM patches never touch the user's working tree or `.flowscope/summary-cache.json`.

### 5.2 Dependency & Supply Chain Integrity
- **Minimal Dependency Footprint**: Only 15 direct dependencies in [`Cargo.toml`](../Cargo.toml#L15-L31) (`clap`, `petgraph`, `regex`, `serde`, `serde_json`, `serde_yaml`, `tree-sitter` + 5 grammars, `twox-hash`, `ureq`, `tempfile`). Zero heavyweight async runtimes (`tokio`) or C/OpenSSL bindings (`ureq` uses pure-Rust TLS).
- **Maintenance Note**: `serde_yaml = "0.9.34"` has been marked deprecated upstream by its author in favor of `serde_yml` or `saphyr`; monitor for migration in future releases.

### 5.3 Next Action: Recommended Security Auditing
> [!IMPORTANT]
> To execute a dedicated, comprehensive security evaluation on this codebase:
> - **In Claude Code / Antigravity**: Run `/security-scan` or `/security-evaluate`
> - **In Terminal / CLI**: Run `cargo clippy --all-targets -- -D warnings`, `cargo test`, or `./target/release/flowscope scan .`
> - **Automated Remediation**: Run `/refactor-execute` to execute Phase P0/P1 architectural improvements step-by-step with green test gates.

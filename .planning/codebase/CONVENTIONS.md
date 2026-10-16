# Coding Conventions

**Analysis Date:** 2026-10-16

## Naming Patterns

**Files:**
- Rust source modules: `snake_case.rs` inside module directories (`src/engine/propagate.rs`, `src/rules/loader.rs`, `src/ir/parser.rs`) or `mod.rs` for module entrypoints (`src/cli/mod.rs`, `src/engine/mod.rs`, `src/report/mod.rs`).
- Rust integration & contract tests: `snake_case.rs` registered explicitly via `[[test]]` in `Cargo.toml`, prefixed by CWE (`tests/integration/cwe_089.rs`), user-story milestone (`tests/integration/us1_cross_file_return_forward.rs`, `tests/integration/us_golang_parser.rs`), or capability (`tests/integration/test_lsp_integration.rs`, `tests/contract/sarif_schema.rs`).
- Declarative rule and model packs: `kebab-case.yaml` for CWE packs (`rules/python/cwe-089.yaml`, `rules/invariants/cwe-798.yaml`) and `snake_case.yaml` for framework models (`rules/python/fastapi.yaml`, `rules/go/fiber_echo.yaml`).
- Python evaluation harness (`eval/`): `snake_case.py` (`eval/flowscope_runner.py`, `eval/tests/test_metrics.py`).
- VS Code / Cursor extension (`editors/cursor-vscode/`): `camelCase.ts` / `extension.ts`.

**Functions:**
- Rust functions and methods: `snake_case` (`parse_file`, `analyze_function_composed`, `compute_summaries_with_budget`, `load_invariant_rules`).
- CLI subcommand entrypoints follow `run_<command>` convention (`run_scan`, `run_init`, `run_fix`, `run_ai_fix`, `run_pr` in `src/cli/mod.rs` and `src/cli/*.rs`).
- Index/graph builders follow `build_<target>` convention (`build_class_index`, `build_class_hierarchy_index`, `build_class_schema_index`).
- Python functions: `snake_case` (`evaluate_scanner`, `zero_counts`).
- TypeScript functions: `camelCase` (`activate`, `deactivate` in `editors/cursor-vscode/src/extension.ts`).

**Variables:**
- Local variables and parameters: `snake_case` in Rust and Python (`rule_set`, `parsed_files`, `function_index`, `work_budget`).
- Constants: `SCREAMING_SNAKE_CASE` (`IN_SCOPE_CWES` in `src/rules/loader.rs`, `DEFAULT_WORK_BUDGET` in `src/engine/summary.rs`, `LATENCY_CEILING_MS` in `src/report/compare.rs`).
- Environment variable overrides: `FLOWSCOPE_*` in `SCREAMING_SNAKE_CASE` (`FLOWSCOPE_RULES_DIR`, `FLOWSCOPE_INVARIANTS_DIR`, `FLOWSCOPE_MAPPINGS_PATH`, `FLOWSCOPE_CACHE_DIR`, `FLOWSCOPE_TEST_WORK_BUDGET`, `FLOWSCOPE_NO_BANNER`).

**Types:**
- Structs, Enums, and Traits: `PascalCase` (`RuleSet`, `DetectionRule`, `FunctionSummary`, `CoverageGapFinding`, `LlmProvider`, `VerificationStatus`).
- Enum variants: `PascalCase` (`Kind::Source`, `Kind::Propagator`, `Kind::Sanitizer`, `Kind::Sink`, `VerifyRecallError::CorpusNotFound`).
- Error types: suffixed with `Error` (`ParseError` in `src/ir/parser.rs`, `RuleLoadError` in `src/rules/loader.rs`, `ContractParseError` in `src/contracts/mod.rs`, `VerifyRecallError` in `src/report/compare.rs`, `ScanError` in `src/engine/model.rs`).

## Code Style

**Formatting:**
- Tool: `rustfmt` configured via `rustfmt.toml`.
- Key settings in `rustfmt.toml`:
  - `edition = "2024"` (leveraging Rust 2024 features such as `let` chains in `if` conditions)
  - `max_width = 100`
  - `use_field_init_shorthand = true`
  - `use_try_shorthand = true`

**Linting:**
- Tool: `clippy` configured via `clippy.toml` (`msrv = "1.89.0"`).
- Mandatory gate (`AGENTS.md`): `cargo clippy --all-targets -- -D warnings` must pass with zero warnings before any change is complete.
- Dead-code suppressions (`#![allow(dead_code)]`) are restricted to shared test helpers (`tests/common/mod.rs`) where individual test binaries consume different subsets of helper functions.
- Structural matching discipline (`AGENTS.md` Principle I): all source code analysis operates strictly on typed Tree-Sitter AST/IR representations (`src/ir/`), never raw text or regex scans against target code.

## Import Organization

**Order:**
1. Standard library imports (`use std::collections::{BTreeSet, HashMap};`, `use std::fs;`, `use std::path::{Path, PathBuf};`).
2. External crate imports (`use clap::Parser;`, `use serde::{Deserialize, Serialize};`).
3. Internal crate/module imports (`use crate::engine::{self, ScanError, ScanRun};`, `use super::model::{DetectionRule, Kind, RuleSet};`).

**Path Aliases:**
- Uses standard Rust `crate::` for cross-module imports and `super::` for sibling submodules within the same domain directory.
- Re-exports key domain types at module boundaries (`src/engine/mod.rs` re-exports `pub use model::{Finding, ScanError, ScanRun};`, `src/lib.rs` re-exports `pub use cli::run;`).
- Integration and contract tests share `tests/common/mod.rs` via `#[path = "../common/mod.rs"] mod common;`.

## Error Handling

**Patterns:**
- **Domain-specific error structs and enums**: Pure library modules define lightweight error types implementing `std::fmt::Display` (and `std::error::Error` where needed) without third-party error macro crates (`anyhow`/`thiserror` are intentionally omitted to keep dependencies minimal):
  - `ParseError { pub message: String }` in `src/ir/parser.rs`
  - `RuleLoadError { pub message: String }` in `src/rules/loader.rs`
  - `ContractParseError { pub message: String }` in `src/contracts/mod.rs`
  - `VerifyRecallError` enum in `src/report/compare.rs`
- **Result<T, String> at CLI/remediation boundaries**: Internal orchestration and provider traits (`LlmProvider::generate_patch` in `src/remediation/provider/mod.rs`, `src/git/mod.rs`, `src/cli/pr.rs`) return `Result<T, String>` with descriptive context formatted via `.map_err(|e| format!("...: {e}"))?`.
- **Per-file error isolation during scans**: Unparseable or unreadable target files never abort a multi-file scan. Instead, `src/cli/mod.rs` records a `ScanError { file, reason }` into `ScanRun.errors` and continues scanning remaining files.
- **Explicit complexity bounds (`CoverageGapFinding`)**: When interprocedural summary analysis exceeds the work budget in `src/engine/summary.rs`, it emits a distinct `CoverageGapFinding` rather than a `Finding` or a panic, preserving precision/recall integrity.
- **Secret redaction in error paths**: Network-backed remediation providers (`src/remediation/provider/mod.rs`) pass all `ureq` error messages through `redact_secrets(&message, &[&api_key])` so API keys never leak into stderr or logs.
- **Distinct CLI exit codes**: `src/cli/mod.rs` returns `std::process::ExitCode` (`0` for clean scan/pass, `1` for findings when `--fail-on-findings` is set or when benchmark gates fail, and `2` for CLI argument/setup errors).

## Logging

**Framework:** Standard streams (`println!` for structured/CLI output on `stdout`, `eprintln!` for diagnostics, banners, and errors on `stderr`). No external logging crate (`log`/`tracing`) is used, maintaining zero telemetry and minimal binary footprint.

**Patterns:**
- Machine-readable outputs (SARIF JSON, JSON reports, Markdown/HTML reports when `--output` is omitted, LSP JSON-RPC frames) write exclusively to `stdout`.
- Human-facing errors, warnings, and the CLI ASCII banner write to `stderr` via `eprintln!("error: ...")` or `eprintln!("warning: ...")` so `stdout` pipelines (`flowscope scan . | jq`) remain uncorrupted.
- Banner suppression is controlled via `--no-banner` or `FLOWSCOPE_NO_BANNER=1` (`src/cli/mod.rs`).

## Comments

**When to Comment:**
- Every module starts with `//!` module-level documentation linking back to the architectural specification, contract, or phase design doc (`//! Rule-set loader (contracts/detection-rule-schema.md)...`, `//! Phase 23 (design spec 3.2)...`).
- Comments explain *why* a design decision, invariant, or edge-case guard exists rather than restating the code (e.g., explaining why `BTreeSet`/`paths.sort()` is required for deterministic SARIF output in `src/rules/loader.rs`, or why `redact_secrets` ignores strings shorter than 8 characters in `src/remediation/provider/mod.rs`).

**Doc Comments (`///` / `//!`):**
- Public structs, enum variants, traits, and non-trivial helper functions use `///` rustdoc comments with intra-doc links (`[`cli::run`]`, `[`report::pr`]`).
- Citations to functional requirements (`FR-006`, `FR-008`), specs (`specs/004-intrafile-function-summaries/data-model.md`), and review findings are preserved inline in doc comments.

## Function Design

**Size:**
- Focused helper functions for AST node lowering, graph traversal, and formatting (`collect_yaml_files_into` in `src/rules/loader.rs`, `render_error_into` in `src/report/mod.rs`).
- Larger state-machine functions (`analyze_function_composed` in `src/engine/propagate.rs`, `parse_file` in `src/ir/parser.rs`) delegate per-construct handling to dedicated helper functions.

**Parameters:**
- Prefer borrowed slices and references (`&Path`, `&str`, `&[PathBuf]`, `&RuleSet`) over owned values.
- Optional cross-procedural indices (`Option<&FunctionIndex>`, `Option<&SummaryTable>`, `Option<&NamingEnv>`) are passed explicitly to analysis functions (`src/engine/propagate.rs`) so single-function and composed interprocedural callers share the same core entrypoint.

**Return Values:**
- Fallible I/O and parsing functions return `Result<T, CustomError>` or `Result<T, String>`.
- Pure analysis passes return owned collections (`Vec<Finding>`, `SummaryComputation`, `RuleSet`) deterministically ordered via `BTreeMap`/`BTreeSet` or explicit `.sort()`.

## Module Design

**Exports:**
- `src/lib.rs` exposes public domain modules (`pub mod cli`, `pub mod git`, `pub mod ir`, `pub mod lsp`, `pub mod remediation`, `pub mod report`, `pub mod rules`) while keeping internal plumbing private (`mod contracts`, `mod engine`, `mod sarif`) or selectively re-exported.
- Internal helpers shared across submodules use `pub(crate)` visibility (`pub(crate) fn default_rules_dir()` in `src/cli/mod.rs`, `pub(crate) fn redact_secrets(...)` in `src/remediation/provider/mod.rs`).

**Barrel Files:**
- Domain directories use `mod.rs` (`src/engine/mod.rs`, `src/rules/mod.rs`, `src/report/mod.rs`, `src/remediation/mod.rs`, `src/cli/mod.rs`) to declare submodules and re-export primary types (`pub use model::{Finding, ScanError, ScanRun};`).
- Submodules are split by responsibility: `model.rs` for data structures, `loader.rs`/`schema.rs` for validation and I/O, and algorithm-specific files (`propagate.rs`, `summary.rs`, `invariants.rs`).

---

*Convention analysis: 2026-10-16*

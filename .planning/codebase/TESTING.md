# Testing Patterns

**Analysis Date:** 2026-10-16

## Test Framework

**Runner:**
- Rust: Built-in `cargo test` harness (`edition = "2024"`, `Cargo.toml`).
- Python Evaluation Harness (`eval/`): `pytest` configured via `eval/pyproject.toml` (`testpaths = ["tests"]`, `pythonpath = ["."]`, standard library only).

**Assertion Library:**
- Rust: Standard library assertions (`assert!`, `assert_eq!`, `assert_ne!`) combined with `serde_json::Value` structural inspection and `tempfile::tempdir()` for isolated filesystem sandboxes.
- Python (`eval/tests/`): `pytest` assertions (`assert`, `pytest.raises`).

**Run Commands:**
```bash
cargo test                                      # Run all Rust unit, contract, and integration tests
cargo test --test cwe_089                       # Run a single integration or contract test binary
cargo clippy --all-targets -- -D warnings       # Lint all library, binary, and test targets
pytest eval/tests                               # Run Python evaluation harness unit/integration tests
./scripts/run_benchmark.sh                      # Build release binary and run CVE dataset evaluation harness
```

## Test File Organization

**Location:**
- **Co-located unit tests**: Inside `src/**/*.rs` within `#[cfg(test)] mod tests { ... }` blocks (e.g., `src/ir/parser.rs`, `src/engine/summary.rs`, `src/rules/schema.rs`, `src/remediation/provider/mock.rs`).
- **Separate contract & integration tests**: Under `tests/contract/` (12 test binaries) and `tests/integration/` (124 test binaries), each explicitly declared as a `[[test]]` target in `Cargo.toml`.
- **Evaluation harness tests**: Under `eval/tests/test_*.py`.

**Naming:**
- CWE detection suites: `tests/integration/cwe_<number>.rs` (`tests/integration/cwe_089.rs`, `tests/integration/cwe_022_zipslip.rs`).
- User-story and feature suites: `tests/integration/us<N>_<feature>.rs` or `tests/integration/test_<feature>.rs` (`tests/integration/us1_from_import.rs`, `tests/integration/test_lsp_integration.rs`).
- Contract suites: `tests/contract/<contract_name>.rs` (`tests/contract/sarif_schema.rs`, `tests/contract/test_benchmark_scoring_gate.rs`).

**Structure:**
```
tests/
├── common/
│   └── mod.rs                  # Shared CLI execution & SARIF assertion helpers
├── contract/                   # Schema, CLI flag, LSP protocol, and benchmark gate contracts
│   ├── sarif_schema.rs
│   ├── codeflows_shape.rs
│   ├── test_lsp_server.rs
│   └── test_benchmark_scoring_gate.rs
├── integration/                # End-to-end taint, cross-file, cross-service, and CLI tests
│   ├── cwe_089.rs
│   ├── us1_from_import.rs
│   ├── us2_ai_remediation_reverification.rs
│   └── ...
└── fixtures/                   # Vulnerable and safe multi-language test corpora
    ├── crossfile/
    ├── crossmodule/
    ├── crossservice/
    ├── crossservice_grpc/
    ├── edge_cases/
    ├── interprocedural/
    └── synth/
```

## Test Structure

**Suite Organization:**
```rust
//! CWE-089 (SQL Injection): Acceptance Scenarios 1-3 (spec.md User Story 1).
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan, synth_python_dir};

fn dir() -> std::path::PathBuf {
    synth_python_dir("cwe-089-sql-injection")
}

#[test]
fn negative_sample_not_flagged() {
    let outcome = run_scan(&[&dir().join("negative_1.py")]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-089"),
        "parameterized-query negative sample should not be flagged"
    );
}

#[test]
fn vuln_variant_1_flagged_fstring() {
    let outcome = run_scan(&[&dir().join("vuln_variant_1.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-089"));
}
```

**Patterns:**
- **Setup pattern**: Tests either reference static fixture directories via `tests/common/mod.rs` (`repo_root()`, `synth_python_dir()`) or materialize ephemeral source files inside `tempfile::tempdir().unwrap()` so filesystem mutations never touch the working tree.
- **Teardown pattern**: Automatic RAII cleanup via `tempfile::TempDir` drop when the test scope exits.
- **Assertion pattern**: Positive vulnerable variants (`vuln_variant_*`) are always paired with negative/sanitized variants (`negative_*`, `us2_*_sanitizes_*`, `*_no_taint.rs`) to enforce both recall and zero false-positive regressions.

## Mocking

**Framework:** Hand-written deterministic test doubles implementing domain traits (`src/remediation/provider/mock.rs`) and local ephemeral Git repositories (`tempfile::tempdir()` + `git init --bare`). No third-party mocking macro crate is used.

**Patterns:**
```rust
// Deterministic offline LLM provider in `src/remediation/provider/mock.rs`
let provider = Box::new(MockProvider::with_responses(vec![LlmPatchResponse {
    explanation: "Replaced tainted query with parameterized query".to_string(),
    patches: vec![FilePatchCandidate {
        file: file_path.clone(),
        original_snippet: orig,
        replacement_snippet: repl,
        explanation: "Parameterized SQL query".to_string(),
    }],
    raw_response: "Mock response".to_string(),
}]));
let coordinator = RemediationCoordinator::new(provider, rules_dir, invariants_dir);
```

**What to Mock:**
- External LLM API calls (`MockProvider` in `src/remediation/provider/mock.rs` replaces Anthropic/OpenAI/Gemini/Ollama HTTP endpoints so CI remains 100% offline per `AGENTS.md` Principle IV).
- Remote Git origins (`tests/integration/us_remote_git_scan.rs` and `tests/integration/test_pr_generation.rs` use local `file://` or bare `TempDir` Git repositories instead of network calls).

**What NOT to Mock:**
- The Tree-Sitter parser, CFG/DFG builders, taint propagation engine, rule loader, or SARIF serializer. Even in remediation and LSP tests, candidate patches and document updates are verified by running the real `flowscope` analysis pipeline end-to-end.

## Fixtures and Factories

**Test Data:**
```rust
// Inline source fixture materialized into a temporary directory (`tests/integration/us2_ai_remediation_reverification.rs`)
const VULNERABLE_SOURCE: &str = r#"import sqlite3

def lookup_account(account_id):
    query = f"SELECT * FROM accounts WHERE name = '{account_id}'"
    return conn.execute(query).fetchall()
"#;

let temp_dir = tempfile::tempdir().unwrap();
let file_path = temp_dir.path().join("db.py");
std::fs::write(&file_path, VULNERABLE_SOURCE).unwrap();
```

**Location:**
- Shared multi-file fixtures live under `tests/fixtures/` organized by analysis scope:
  - `tests/fixtures/interprocedural/` — single-file multi-function taint and sanitization cases.
  - `tests/fixtures/crossfile/` — same-package import chains, cycles, and partial sanitization.
  - `tests/fixtures/crossmodule/` — multi-package imports, `__init__.py` re-exports, namespace packages.
  - `tests/fixtures/crossservice/` and `tests/fixtures/crossservice_grpc/` — multi-service OpenAPI and Protobuf/gRPC taint flows.
  - `tests/fixtures/edge_cases/` — syntax errors, branch sanitization, re-tainting.
  - `tests/fixtures/synth/` — synthetic multi-language ground-truth corpus (`gold.sarif.json`) used by smoke and recall verification gates.
- Held-out CVE benchmark slices live under `eval/data/` (`sample_diversevul.jsonl`, `sample_primevul.jsonl`).

## Coverage

**Requirements:**
- Recall & Precision Gate (`AGENTS.md` Principle VI & `tests/contract/test_benchmark_scoring_gate.rs`): >85% precision, 100% SARIF `codeFlows` fidelity, and <25ms full-scan latency (<15ms LSP keystroke latency), with benchmark Coefficient of Variation `CV <= 0.05` enforced in `.github/workflows/bench.yml`.
- CWE & Framework Model Coverage Matrix tracked via `flowscope coverage` (`src/report/coverage.rs`, tested in `tests/integration/us_coverage_matrix.rs`).

**View Coverage:**
```bash
cargo run -- coverage --format html --output coverage-matrix.html
cargo run -- compare --verify-recall --threshold 0.85 --language python --format json
```

## Test Types

**Unit Tests:**
- Co-located `#[cfg(test)]` modules in `src/**/*.rs` testing individual AST/IR lowerings (`src/ir/parser.rs`, `src/ir/javascript.rs`), CFG construction (`src/ir/cfg.rs`), function summary fixed-point convergence (`src/engine/summary.rs`), cache hashing (`src/engine/cache.rs`), rule schema validation (`src/rules/schema.rs`), and report escaping/rendering (`src/report/escape.rs`, `src/report/html.rs`).

**Contract Tests (`tests/contract/`):**
- Verify external interfaces and invariants: SARIF v2.1.0 schema structure (`tests/contract/sarif_schema.rs`, `tests/contract/sarif_taxa_schema.rs`), `codeFlows` step ordering (`tests/contract/codeflows_shape.rs`), coverage-gap reporting (`tests/contract/coverage_gap_shape.rs`), summary cache schema (`tests/contract/summary_cache_schema.rs`), LSP JSON-RPC protocol framing (`tests/contract/test_lsp_server.rs`), and benchmark scoring gate honesty (`tests/contract/test_benchmark_scoring_gate.rs`).

**Integration / E2E Tests (`tests/integration/`):**
- Invoke the compiled binary (`env!("CARGO_BIN_EXE_flowscope")`) via `tests/common/mod.rs` (`run_scan`, `run_scan_with_env`, `run_raw`, `run_raw_with_env`) or exercise public library pipelines (`flowscope::cli::run_with_args`, `flowscope::remediation`) against real files and directories.

## Common Patterns

**CLI Binary Execution & Environment Override Testing:**
```rust
// Using `tests/common/mod.rs` to test cache reuse or budget exhaustion via env vars
let temp_cache = tempfile::tempdir().unwrap();
let outcome = run_scan_with_env(
    &[&fixture_path],
    &[
        ("FLOWSCOPE_CACHE_DIR", temp_cache.path().to_str().unwrap()),
        ("FLOWSCOPE_TEST_WORK_BUDGET", "2"),
    ],
);
assert_eq!(outcome.exit_code, 0);
```

**Error & Partial-Failure Testing:**
```rust
// Verifying per-file error isolation (`tests/integration/partial_failure.rs`)
// Scanning a syntax-error file alongside a valid vulnerable file must still exit 0,
// emit the valid finding in `runs[0].results`, and record the parse failure in
// `runs[0].invocations[0].toolExecutionNotifications`.
let outcome = run_scan(&[&bad_file, &good_vuln_file]);
assert_eq!(outcome.exit_code, 0);
assert!(contains_rule(&outcome.sarif, "CWE-078"));
```

---

*Testing analysis: 2026-10-16*

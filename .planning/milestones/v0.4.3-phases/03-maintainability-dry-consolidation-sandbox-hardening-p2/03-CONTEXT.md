# Phase 3: Maintainability, DRY Consolidation & Sandbox Hardening (P2) - Context

**Gathered:** 2026-10-16
**Status:** Ready for planning
**Mode:** Auto-generated (Infrastructure/DRY & Hardening Phase)

<domain>
## Phase Boundary

Eliminate duplicated suppression and MITRE mapping logic across frontends/reporters and harden filesystem sandbox and git subprocess boundaries (`DRY-01`, `DRY-02`, `SNDX-01`).

</domain>

<decisions>
## Implementation Decisions

### Unified AST/String-Aware Comment Suppression Parsing (`DRY-01`)
- Extract a shared inline comment suppression parser in `src/ir/` (e.g., `src/ir/suppressions.rs` or in `src/ir/mod.rs`) used by `src/ir/python.rs`, `src/ir/javascript.rs`, and `src/ir/golang.rs`.
- Use Tree-sitter `comment` / `line_comment` / `block_comment` CST nodes (or string-aware scanning over the CST/source) to extract `flowscope: ignore` directives (`SuppressedRule::All` and `SuppressedRule::Specific(String)`) instead of naive `line.find("//")` or `line.find('#')` text scanning.
- Ensure URLs or string literals containing `"//"` or `"#"` (e.g., `"https://example.com/api // flowscope: ignore"`) are never misclassified as comments, while real trailing comments after string literals (e.g., `fetch("https://example.com?q=" + tainted) // flowscope: ignore[CWE-918]`) are accurately parsed.
- Add unit tests for Python, JS/TS, and Go covering URLs in string literals alongside trailing `flowscope: ignore` comments.

### Canonical MITRE Mapping Consolidation (`DRY-02`)
- Remove the duplicate hardcoded `cwe_metadata` match table in `src/report/pr.rs` (lines ~217-370) and query the canonical `rules/mappings/mitre.json` loader in `src/report/mitre.rs` (extending `src/report/mitre.rs` with any helper lookup methods or remediation guidance needed by `src/report/pr.rs` and `rules/mappings/mitre.json`).
- Ensure `src/report/pr.rs` output remains 100% backwards-compatible with existing PR review report tests (`tests/contract/pr_review_schema.rs` and `tests/integration/us4_pr_review.rs`).

### Remediation Sandbox Relative Path Preservation & Git Subprocess Hardening (`SNDX-01`)
- In `src/remediation/verify.rs::write_sandbox`, preserve sanitized relative directory paths under `sandbox_dir` instead of flattening via `.file_name()`, rejecting any `Component::ParentDir` (`..`) or absolute escape so multi-file patches with identical basenames (e.g., `src/a/handler.py` and `src/b/handler.py`) never collide.
- In `src/git/mod.rs`, replace manual `std::env::temp_dir().join(format!("flowscope-base-{}", std::process::id()))` with `tempfile::TempDir` RAII cleanup, and add `"--"` path separators before file/revision arguments in `git diff` / `git show` invocations to prevent option injection on filenames starting with `-`.
- Add unit tests in `src/remediation/verify.rs` and `src/git/mod.rs` verifying multi-directory sandbox preservation, `..` path traversal rejection, and git `--` separator handling.

### Claude's Discretion
- Exact helper function signatures in `src/ir/` and `src/report/mitre.rs` provided all existing contract and integration tests pass.

</decisions>

<code_context>
## Existing Code Insights

### Reusable Assets
- `src/ir/mod.rs`: `Suppression`, `SuppressedRule` types.
- `src/report/mitre.rs` and `rules/mappings/mitre.json`: Canonical MITRE CWE/CAPEC/ATT&CK/ATLAS mapping infrastructure.
- `tempfile = "3.10"`: Already in `Cargo.toml` dependencies.

### Established Patterns
- Tree-sitter cursor traversal (`TreeCursor`) across `python.rs`, `javascript.rs`, and `golang.rs`.

### Integration Points
- `src/ir/mod.rs`, `src/ir/python.rs`, `src/ir/javascript.rs`, `src/ir/golang.rs`, `src/report/mitre.rs`, `src/report/pr.rs`, `rules/mappings/mitre.json`, `src/remediation/verify.rs`, `src/git/mod.rs`.

</code_context>

<specifics>
## Specific Ideas

Refer to `docs/ARCHITECTURE_REVIEW.md` sections P2.1, P2.2, and P2.3 for exact file coordinates and line numbers.

</specifics>

<deferred>
## Deferred Ideas

None — all P2 items are in scope for Phase 3.

</deferred>

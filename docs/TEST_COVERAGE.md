# Test Suite & Coverage Report — `flowscope`

**Date:** `2026-10-18` (at `v0.4.4` release prep, on top of `520eed3`)
**Tooling used:** `cargo-llvm-cov 0.9.1` (`cargo llvm-cov --workspace --all-targets`)

This is the first coverage report for the repository, so there is no earlier baseline to compare against.

---

## 1. Test Suite Inventory

| Dimension | Value |
|---|---|
| Test framework(s) | Rust built-in `#[test]` (unit tests in 33 `src/` files, integration/contract tests in `tests/`) |
| Total test files | 280 under `tests/`, plus 33 `src/` files with unit tests |
| Total test cases | 594, all passing |
| CI-enforced? | **No.** `.github/workflows/` (`bench.yml`, `flowscope-scan.yml`, `release.yml`) runs neither `cargo test` nor `cargo clippy`; the gate in `AGENTS.md` is local only |
| Runtime | About 2 minutes. `test_real_world_remote_git_repo_scan_gods_eye_view` alone takes ~100 s because it clones a GitHub repository |

---

## 2. Coverage Summary

| Metric | Value | Source |
|---|---|---|
| Line coverage | **88.74%** (18,372 / 20,704) | `cargo llvm-cov` |
| Function coverage | **85.48%** (1,213 / 1,419) | `cargo llvm-cov` |
| Region coverage | 88.51% (27,845 / 31,458) | `cargo llvm-cov` |
| Branch coverage | Not measured | Needs nightly `-Z coverage-options=branch` |

> **Caveat:** llvm-cov records one copy of each function per test binary, so its per-binary "count 0" entries overstate the gaps. The gap lists below come from merging those copies by source location. 204 locations were never run by any test; 26 of them are whole `fn` items.

| Lowest-covered files (lines) | Cover |
|---|---|
| `src/remediation/provider/ollama.rs` | 40.4% |
| `src/remediation/provider/anthropic.rs` | 46.0% |
| `src/remediation/provider/gemini.rs` | 53.5% |
| `src/remediation/provider/openai.rs` | 54.9% |
| `src/remediation/interactive.rs` | 59.9% |
| `src/cli/fix.rs` | 62.4% |
| `src/rules/schema.rs` | 64.3% |
| `src/lsp/mod.rs` | 68.6% |

---

## 3. Coverage Gaps (Prioritized)

### P0 — Untested code on the critical/security path

| Function/Module | File | Why it matters |
|---|---|---|
| ~~`apply_remediation`~~ **Fixed in v0.4.4** | `src/cli/fix.rs` | It is the only code that overwrites user source files (`flowscope fix --apply`), and only a single-sink test exercised it. With two findings in one file, the `import shlex` line added by the first patch shifted the second patch onto the unrelated line above its sink: the sink stayed vulnerable and the run still printed `Applied 2 of 2`. CRLF files were also rewritten with LF. Both reproduced by failing tests. **Fix:** patches account for lines already inserted, refuse to write when the target line no longer equals `original_line` (exit `1`), and keep each line's ending. Covered by `test_flowscope_fix_apply_two_sinks_in_one_file`, `test_flowscope_fix_apply_preserves_crlf_line_endings` and three `cli::fix` unit tests. |
| `generate_patch` (all four live providers), `build_remediation_prompt` | `src/remediation/provider/{anthropic,openai,gemini,ollama}.rs`, `src/remediation/provider/mod.rs:77` | Network egress of the user's source code. `build_remediation_prompt` (the exact text sent to the external LLM) has never run under test. `redact_secrets` is unit-tested on its own, but no test checks that a provider's error path actually goes through it. |
| `fix` fallback proposals | `src/cli/fix.rs:576` and similar | The fallback `patched_line` appends a `# remediated: …` comment and nothing else. `fix --apply` applies it with no re-scan, so the vulnerability is untouched but counted as applied. `#` is also a syntax error in JS/TS/Go if a non-Python finding reaches this path (unverified). |

### P1 — Untested core execution paths

| Function/Module | File | Why it matters |
|---|---|---|
| `LspHandler::analyze_text` / `textDocument/didSave` | `src/lsp/handler.rs:98`, `src/lsp/mod.rs:186` | Never run. This is the save-time analysis path and where the v0.4.4 summary-cache pruning applies. A regression would be invisible. |
| LSP frame decoding | `src/lsp/mod.rs:56` | The invalid-UTF-8 body branch (untrusted editor input) is never run. |
| `run_wizard_prompt` | `src/remediation/interactive.rs:201` | The interactive `fix --ai` path is never run. |
| Dead code left by `6fcbc2c` | `src/engine/summary.rs:608` `extract_resolvable_calls`, `src/engine/propagate/schema.rs:93` `resolve_class_schema`, `:256` `collect_dto_field_names`, `src/engine/propagate/receiver.rs:110` `resolve_constructor` | All are `#[allow(dead_code)]` with zero callers. Their indexed replacements are what actually run, so delete these rather than test them. |
| Rule schema validation | `src/rules/schema.rs` (64%) | Validates user-supplied YAML rules and models. The rejection branches are mostly untested, so a malformed pack may be accepted or rejected for the wrong reason. |
| Cross-file DTO/receiver resolution | `src/engine/propagate/schema.rs` (77%), `receiver.rs` (87%) | Recall dimensions 3–5 (`AGENTS.md` Principle VI). Uncovered branches are the cross-file fallbacks that v0.4.4 rewrote. |

### P2 — Untested edge cases / error handling

| Function/Module | File | Missing scenario |
|---|---|---|
| `git` subprocess wrappers | `src/git/mod.rs:101–238` | Every `map_err` branch: `git` missing from `PATH`, `clone`/`checkout`/`diff`/`show` failing, non-UTF-8 diff output. |
| Sandbox writes | `src/remediation/verify.rs:415–458` | A target with no file name, and temp-dir/write failures. |
| Embedded-pack parse errors | `src/rules/loader.rs:89–468` | Corrupt embedded or on-disk packs. These are low risk because embedded packs are fixed at compile time. |
| `fix --sarif` | `src/cli/fix.rs:381` | An unreadable or invalid SARIF input file. |

---

## 4. Shell Test-Quality Checklist (if applicable)

Not applicable to the Rust core. The shell parts (`scripts/sync_repo.sh`, `gh_pr.sh`) were not audited here.

---

## 5. Recommended Additions (Action Plan)

1. ~~**Fix and test `apply_remediation` (P0).**~~ **Done in v0.4.4.** A stale-line guard, an inserted-line offset and per-line endings, with two integration tests and three unit tests in `src/cli/fix.rs`. (A file edited between scan and apply can't happen inside one `fix` run, so that case is a unit test on the guard.)
2. **Make the comment-only fallback a non-patch (P0).** Report it as "no automatic fix" rather than applying a comment, or re-scan after `--apply` and report patches that didn't remove the finding.
3. **Provider egress tests (P0).** Point each provider at a local stub HTTP server (`127.0.0.1`, no real network). Assert on the exact `build_remediation_prompt` body and that error messages containing the API key come back `[REDACTED]`.
4. **LSP `didSave` contract test (P1).** Add it to `tests/contract/test_lsp_server.rs`: open, edit, save, check that diagnostics are published, and that the summary cache's size stays bounded across edits.
5. **Delete the four dead functions (P1).**
6. **Add CI (blocking).** Add a workflow that runs `cargo clippy --all-targets -- -D warnings` and `cargo test`, plus `cargo llvm-cov --fail-under-lines 88` as a never-drop-below-baseline gate.
7. **Move the network test out of the default suite.** Mark `test_real_world_remote_git_repo_scan_gods_eye_view` `#[ignore]` (run it in a nightly job). It takes about 100 s, fails offline, and goes against the air-gapped principle for the default gate.

---

## 6. What's Already Solid

- **Core engine**: `engine/naming.rs` 99.4%, `engine/propagate/context.rs` 100%, `engine/cache.rs` 98.1%, `engine/propagate/expr.rs` 97.2%, `engine/summary.rs` 96.6%, `engine/propagate/sinks.rs` 96.9%, `ir/parser.rs` 95.5%, `engine/pipeline.rs` 93.3%.
- **Reports**: `report/coverage.rs` 98.4%, `report/mod.rs` 96.9%, `report/mitre.rs` 97.6%, `report/escape.rs` 100%.
- **Remediation verification**: the verifier's loop is covered by regression tests for suppression-only patches, a pre-existing suppression, malformed-reply retries, and sandbox path traversal.
- Every v0.4.3 review fix that touches the engine (SCC edges, context-hashed cache keys, dotted TS/JS modules) has an end-to-end repro that passes.

# Codebase Concerns

**Analysis Date:** 2026-10-16

## Tech Debt

**Monolithic Engine & Parser Modules:**
- Issue: Core analysis, parsing, and reporting modules have grown into 1,000–2,400+ line single files with deeply nested match arms and functions requiring `#[allow(clippy::too_many_arguments)]` (up to 10–11 parameters).
- Files: `src/engine/propagate.rs` (2,438 lines), `src/ir/parser.rs` (1,683 lines), `src/report/compare.rs` (1,601 lines), `src/report/pdf.rs` (1,547 lines), `src/report/html.rs` (1,438 lines), `src/ir/javascript.rs` (1,388 lines), `src/ir/golang.rs` (1,113 lines), `src/cli/mod.rs` (1,110 lines)
- Impact: High cognitive load when adding new IR variants or propagation rules; every new index (`ClassIndex`, `ClassHierarchyIndex`, `ClassSchemaIndex`) requires threading additional parameters through `analyze_function_composed`, `analyze_for_cwe`, and `collect_summary_facts`.
- Fix approach: Introduce an `AnalysisContext<'a>` / `WorldIndex<'a>` struct in `src/engine/propagate.rs` encapsulating `rules`, `function_index`, `summaries`, `naming_env`, `contracts`, `class_index`, `class_hierarchy`, and `class_schemas`, and split `src/engine/propagate.rs` into submodules (`call_resolution.rs`, `guard_eval.rs`, `collection_lowering.rs`).

**Unimplemented Real LLM Response Parsing in AI Remediation Providers:**
- Issue: All four network-backed LLM providers (`openai`, `anthropic`, `gemini`, `ollama`) send prompts over HTTP and capture raw text, but unconditionally return `Err(unparsed_response_error(...))` without parsing model responses into `FilePatchCandidate` structs. Only `MockProvider` returns structured patches.
- Files: `src/remediation/provider/mod.rs`, `src/remediation/provider/openai.rs`, `src/remediation/provider/anthropic.rs`, `src/remediation/provider/gemini.rs`, `src/remediation/provider/ollama.rs`
- Impact: Running `flowscope fix --ai --provider <openai|anthropic|gemini|ollama>` or `flowscope pr --ai` makes a live API call and immediately fails with an unparsed response error.
- Fix approach: Define a structured JSON output schema (or fenced diff block parser) in `src/remediation/provider/mod.rs` and parse responses into `Vec<FilePatchCandidate>` across all four provider implementations.

**Duplicated Scan & Analysis Pipeline Setup Across Entrypoints:**
- Issue: The multi-pass scan pipeline (rule loading, package root discovery, `NamingEnvironment` construction, `compute_summaries_with_budget`, `ClassIndex` / `ClassHierarchyIndex` / `ClassSchemaIndex` building, invariant checking, and `analyze_function_composed` loops) is duplicated across four separate call sites with subtle divergences.
- Files: `src/cli/mod.rs`, `src/cli/fix.rs`, `src/remediation/context.rs`, `src/lsp/handler.rs`
- Impact: Bug fixes or new analysis passes (e.g., deduplication, comment suppressions, custom model loading) applied to `src/cli/mod.rs` are partially omitted in `src/lsp/handler.rs` and `src/remediation/context.rs`.
- Fix approach: Consolidate the multi-pass analysis pipeline into a single canonical orchestrator in `src/engine/mod.rs` consumed by CLI scan, fix, remediation verification, and LSP.

**Hardcoded `/tmp` Summary Cache Path in LSP Handler:**
- Issue: `LspHandler::analyze_text` passes `&PathBuf::from("/tmp")` as `cache_dir` to `engine::summary::compute_summaries_with_budget`, reading and writing `/tmp/summary-cache.json` on every keystroke (`didOpen`, `didChange`, `didSave`).
- Files: `src/lsp/handler.rs`, `src/engine/cache.rs`
- Impact: Shared `/tmp/summary-cache.json` causes cross-workspace cache collisions, unnecessary disk I/O during in-memory editing, and potential permission failures on multi-user systems.
- Fix approach: Add an in-memory or `Option<&Path>` cache mode to `compute_summaries_with_budget` so `LspHandler` maintains summaries in memory without writing to `/tmp`.

## Known Bugs

**JavaScript, TypeScript, and Go Syntax Errors Bypass AST Validation Gate:**
- Symptoms: `parse_javascript_file` and `parse_golang_file` do not check `root.has_error()` on the Tree-sitter parse tree (unlike `parse_file` for Python in `src/ir/parser.rs:50`).
- Files: `src/ir/javascript.rs`, `src/ir/golang.rs`, `src/remediation/verify.rs`
- Trigger: Passing syntactically invalid `.js`, `.ts`, `.tsx`, or `.go` files to `flowscope scan` or generating a broken JS/TS/Go patch during `RemediationCoordinator::coordinate_remediation`.
- Workaround: Documented in `src/remediation/verify.rs:397-399`; `check_syntax` only rejects invalid syntax for Python files while silently accepting partial error trees for JS/TS/Go.

**LSP Quick-Fix Code Actions Use `#` Comment Prefix for Go Files:**
- Symptoms: Triggering the "Suppress Flowscope CWE-XXX on this line" quick-fix in an IDE on a `.go` file inserts `# flowscope: ignore[CWE-XXX]` instead of `// flowscope: ignore[CWE-XXX]`, producing a Go syntax error.
- Files: `src/lsp/handler.rs`
- Trigger: Request `textDocument/codeAction` on any `.go` document in `src/lsp/handler.rs:203-214`, where `is_js` only checks `.js`, `.ts`, `.jsx`, `.tsx` and defaults all other extensions to `#`.
- Workaround: Manually change `#` to `//` after applying the LSP code action.

**LSP File URI Decoding Does Not Handle Percent-Encoded Paths or Windows Drive Letters:**
- Symptoms: `uri_to_path` in `src/lsp/handler.rs:248-253` only strips the literal `"file://"` prefix without decoding percent-encoded characters (such as `%20` for spaces) or normalizing Windows `file:///C:/...` paths.
- Files: `src/lsp/handler.rs`
- Trigger: Opening a file in an IDE whose workspace path contains spaces or special characters.
- Workaround: Use workspace paths without spaces or URL-encoded characters.

**Remediation Sandbox Flattening Rejects Cross-Directory Files Sharing a Basename:**
- Symptoms: `write_sandbox` flattens all `context.target_files` into a single temporary directory by `file_name()` and errors out if two files in a cross-file taint flow share the same basename (e.g., `service_a/handlers.py` and `service_b/handlers.py`, or `pkg/init.py`). Additionally, flattening breaks relative/package imports during sandbox re-verification.
- Files: `src/remediation/verify.rs`
- Trigger: Running `flowscope fix --ai` on a cross-file or cross-module finding spanning files in subdirectories or files with identical basenames.
- Workaround: None for AI sandbox verification; use `flowscope fix` without `--ai`.

## Security Considerations

**Predictable Temporary Directory Creation in `/tmp` for Git Sandboxes:**
- Risk: `clone_remote_repo` constructs sandbox paths in `std::env::temp_dir()` using predictable names (`flowscope_git_{pid}_{timestamp}_{counter}`) and calls `fs::create_dir_all(&temp_dir)` instead of using `tempfile::TempDir` (even though `tempfile` is already a crate dependency in `Cargo.toml`). On shared multi-user systems, this is vulnerable to symlink/TOCTOU attacks in `/tmp`.
- Files: `src/git/mod.rs`
- Current mitigation: Uses nanosecond timestamp, PID, and atomic counter; `ClonedRepoSandbox::Drop` removes the directory.
- Recommendations: Replace manual `std::env::temp_dir().join(...)` in `src/git/mod.rs:60-70` with `tempfile::Builder::new().prefix("flowscope_git_").tempdir()`.

**Argument Injection via Unsanitized `git_ref` and `url` in `git` Subprocesses:**
- Risk: In `src/git/mod.rs:75-120`, user-supplied `url` and `git_ref` (`--ref`) are passed directly as positional arguments to `git clone` and `git checkout` without `--` end-of-options separators or leading-dash validation. A crafted `--ref=--upload-pack=...` or URL starting with `-` can be interpreted as a `git` option.
- Files: `src/git/mod.rs`, `src/report/pr.rs`
- Current mitigation: `Command::new("git")` avoids shell interpolation, preventing direct shell command injection.
- Recommendations: Validate that `git_ref` and `branch_name` do not start with `-`, and pass `--` before positional ref/path arguments where supported by `git`.

**Unbounded `Content-Length` Allocation in LSP Server:**
- Risk: `read_message` in `src/lsp/mod.rs:31-41` parses `Content-Length` into `usize` and immediately executes `vec![0u8; len]` with no upper bound check, allowing a malformed or rogue client message to trigger an immediate OOM panic/abort.
- Files: `src/lsp/mod.rs`
- Current mitigation: Runs locally over stdio between the user's editor and the `flowscope lsp` child process.
- Recommendations: Enforce a maximum message size (e.g., 32 MB) before allocating the buffer in `src/lsp/mod.rs:40`.

**Unsandboxed Source Code Transmission in AI Providers:**
- Risk: When `flowscope fix --ai` is invoked with an external provider (`openai`, `anthropic`, `gemini`), source snippets and vulnerability descriptions from `request.context` are sent to third-party APIs without secret scrubbing on the outbound prompt payload (`redact_secrets` only scrubs the API key from error strings).
- Files: `src/remediation/provider/openai.rs`, `src/remediation/provider/anthropic.rs`, `src/remediation/provider/gemini.rs`
- Current mitigation: `redact_secrets` prevents the provider's own API key from leaking to stderr on HTTP failure (`src/remediation/provider/mod.rs:64-72`).
- Recommendations: Warn or redact high-entropy secrets/tokens (e.g., `CWE-798` findings) from `RemediationPromptRequest` before transmitting code snippets to external LLM endpoints.

## Performance Bottlenecks

**Single-Threaded File Parsing and Fixed-Point Summary Iteration:**
- Problem: All source file reading, Tree-sitter AST parsing (`src/cli/mod.rs:418-442`), fixed-point summary computation (`src/engine/summary.rs:128-289`), and composed function analysis (`src/cli/mod.rs:486-509`) execute sequentially on a single thread.
- Files: `src/cli/mod.rs`, `src/engine/summary.rs`, `src/engine/propagate.rs`
- Cause: No data-parallelism (`rayon` or worker thread pool) is used across files or across independent CWEs (`IN_SCOPE_CWES`). On the 254-file (34,665 LOC) a private Python service benchmark (`docs/comparative_audit_2026-09-28.md`), single-threaded IR analysis took ~18s compared to ~2s–6s for parallelized tools.
- Improvement path: Parallelize Phase 1 file parsing across files and parallelize the outer `for cwe_id in IN_SCOPE_CWES` loop in `src/engine/summary.rs:128` and `src/engine/propagate.rs:240` (since each CWE's summary lattice is independent).

**Repeated `format!("{func:?}")` Debug Formatting for Cache Keys Inside Fixed-Point Loop:**
- Problem: Inside the nested `for cwe_id in IN_SCOPE_CWES` -> `loop` -> `for (file, name) in &all_functions` fixed-point worklist (`src/engine/summary.rs:145-186`), `cache::compute_key` is called on every iteration and executes `hasher.write(format!("{func:?}").as_bytes())` (`src/engine/cache.rs:61`), allocating and formatting the entire `FunctionIr` debug string repeatedly even though `func` is immutable across all CWEs and rounds.
- Files: `src/engine/cache.rs`, `src/engine/summary.rs`
- Cause: `FunctionIr` does not precompute its structural hash once after parsing.
- Improvement path: Precompute a `u64` structural hash per `(PathBuf, String)` function once before the fixed-point loop in `src/engine/summary.rs` and pass that `u64` into `cache::compute_key`.

**Linear Scan Over All `source_files` During Comment Suppression Filtering:**
- Problem: In `src/cli/mod.rs:532-556`, inline comment suppression filtering iterates over `source_files.iter().any(...)` for every finding, matching `sf.path == f.file || sf.path.file_name() == f.file.file_name()`.
- Files: `src/cli/mod.rs`
- Cause: No `HashMap<PathBuf, &HashMap<usize, Vec<String>>>` lookup index is built for `comment_suppressions`, and fallback matching on `file_name()` can falsely suppress a finding in `a/utils.py` if `b/utils.py` has a suppression comment on the same line number.
- Improvement path: Index `comment_suppressions` by canonical `sf.path` in a `HashMap` and remove the ambiguous `file_name()` fallback.

## Fragile Areas

**Literal String-Replace Patch Application in Remediation & Fixers:**
- Files: `src/remediation/verify.rs`, `src/cli/fix.rs`, `src/remediation/provider/mock.rs`
- Why fragile: `src/remediation/verify.rs:179` applies patches via `*buf = buf.replace(&patch.original_snippet, &patch.replacement_snippet)`, replacing all occurrences in the file simultaneously without line-range scoping. Similarly, `src/cli/fix.rs` uses heuristic string matching to wrap arguments in sanitizers.
- Safe modification: Scope replacements to the target function/line span (`start_line..=end_line`) or apply unified diff hunks with context verification.
- Test coverage: Covered for single-occurrence fixtures in `tests/integration/us3_flowscope_fix.rs` and `tests/integration/us2_ai_remediation_reverification.rs`, but untested when identical snippets appear multiple times in a file.

**Line-Based Naive Comment Extraction in JS/TS and Go Parsers:**
- Files: `src/ir/javascript.rs`, `src/ir/golang.rs`
- Why fragile: `extract_js_comment_suppressions` (`src/ir/javascript.rs:107-120`) and `extract_go_comment_suppressions` (`src/ir/golang.rs:88-105`) scan raw lines using `line_str.find("//")` and `line_str.find("/*")`. If a string literal on that line contains `"http://..."` or `"https://..."` before a trailing `// flowscope: ignore` comment, `line_str.find("//")` matches the URL inside the string literal instead of the actual comment, causing `comment.starts_with("flowscope: ignore")` to fail silently.
- Safe modification: Extract comment nodes directly from the Tree-sitter CST (`child.kind() == "comment"`) or scan from the rightmost `//` outside string literals.
- Test coverage: Tested on standalone comment lines in `tests/integration/us4_inline_comment_suppressions.rs`, but not tested on lines containing URL literals (`https://...`) alongside trailing suppression comments.

**Hardcoded In-Scope CWE Array & Rule Discovery:**
- Files: `src/rules/loader.rs`, `src/engine/propagate.rs`, `src/engine/summary.rs`
- Why fragile: `IN_SCOPE_CWES` in `src/rules/loader.rs` is a compile-time fixed array of CWE IDs iterated by `propagate.rs` and `summary.rs`. Custom YAML rules or framework models targeting a CWE ID not listed in `IN_SCOPE_CWES` are accepted by `load_rules` for invariant checks or coverage display, but are silently ignored by the taint propagation and summary engines unless added to `IN_SCOPE_CWES`.
- Safe modification: Derive the active CWE set dynamically from the loaded `RuleSet` (union of `IN_SCOPE_CWES` and all CWE IDs present in `rule_set`), or validate against `IN_SCOPE_CWES` at rule load time.
- Test coverage: `tests/integration/us4_custom_models_flag_scan.rs` only tests custom models using existing in-scope CWEs.

## Scaling Limits

**Global All-Functions Fixed-Point Iteration Bound:**
- Current capacity: Tested up to ~254 files / 34,665 LOC (`docs/comparative_audit_2026-09-28.md`), where `effective_budget` scales to `work_budget.max(all_functions.len() * 15 * IN_SCOPE_CWES.len())` (`src/engine/summary.rs:122-126`).
- Limit: `compute_summaries_with_budget` iterates over `&all_functions` in a flat global loop per round rather than solving Strongly Connected Components (SCCs) in reverse topological order (`petgraph::algo::tarjan_scc` is imported at `src/engine/summary.rs:10` for `sccs` helper functions, but `compute_summaries_with_budget` itself loops over `all_functions` globally). On repositories with 5,000+ functions and deep call chains, every global round re-evaluates all functions whose callees changed.
- Scaling path: Partition the call graph using `tarjan_scc` in `compute_summaries_with_budget` and iterate to a fixed point per SCC in bottom-up topological order, reducing most non-recursive functions to a single evaluation pass.

**Monolithic JSON Summary Cache File (`.flowscope/summary-cache.json`):**
- Current capacity: Single JSON file serialized and deserialized in full via `serde_json` on every scan (`src/engine/cache.rs:139-209`).
- Limit: `cache::save` drops all entries not present in the current scan's `summaries` map (`src/engine/cache.rs:204-208`). Running incremental pre-commit scans on staged files (`flowscope scan file.py`) overwrites `.flowscope/summary-cache.json` with only that single file's summaries, evicting the cached summaries for the rest of the repository.
- Scaling path: Merge newly computed summaries into the existing `CacheFile` map on save (with an LRU/size cap) or shard cache entries by file hash.

## Dependencies at Risk

**`serde_yaml` (0.9.34):**
- Risk: The upstream `serde-yaml` crate (`dtolnay/serde-yaml`) is officially deprecated and archived by its maintainer with no further maintenance or security updates.
- Impact: Used across `src/rules/loader.rs`, `src/contracts/openapi.rs`, and `src/cli/init.rs` to parse all YAML rule packs (`rules/**/*.yaml`), OpenAPI contracts, and `.flowscope.yaml` configs.
- Migration plan: Migrate YAML parsing in `src/rules/loader.rs` and `src/contracts/openapi.rs` to `serde_yml` or `saphyr` / `marked-yaml`.

**`ureq` (2.12.1):**
- Risk: `ureq` 2.x is a legacy major version (succeeded by `ureq` 3.x) and formats full request URLs in `Error::Display`, which previously risked credential leakage if query parameters were used (`src/remediation/provider/mod.rs:53-60`).
- Impact: Used in `src/remediation/provider/*.rs` and `src/report/pr.rs` for synchronous HTTP requests to LLM APIs and GitHub REST API.
- Migration plan: Upgrade to `ureq` 3.x and centralize HTTP client calls behind a single helper with timeouts configured (`timeout_connect` / `timeout_read` are currently unset, risking indefinite hangs on network stalls).

## Missing Critical Features

**TypeScript / JavaScript DTO & Class Field Schema Inference:**
- Problem: `parse_javascript_file` always initializes `class_schemas: Vec::new()` (`src/ir/javascript.rs:95`). Unlike Python (dataclasses, Pydantic `BaseModel`, typed classes) and Go (struct definitions), TypeScript interfaces, Zod schemas, and class property declarations do not seed nested DTO field taint sources.
- Blocks: Automatic taint source seeding on typed request DTO parameters in TypeScript/NestJS/Next.js handlers.

**Single-File Only Analysis in LSP Daemon:**
- Problem: `LspHandler::analyze_text` (`src/lsp/handler.rs:86-94`) parses only the currently edited document (`let parsed_files = vec![source_file.clone()];`) in isolation without indexing workspace imports or cross-file summaries.
- Blocks: Real-time IDE detection of cross-file and cross-module taint flows while editing in VS Code / Cursor.

**AI Remediation Support for Pre-Existing SARIF Reports (`flowscope fix --ai --sarif`):**
- Problem: `run_ai_fix` explicitly rejects `--sarif` (`src/cli/fix.rs:157-162`: `"error: --ai with --sarif is not yet supported; run --ai against source paths directly"`).
- Blocks: Offline/CI two-stage workflows where a scan produces a SARIF artifact in one job and a downstream job runs AI patch generation from that SARIF file.

## Test Coverage Gaps

**Network-Backed LLM Providers (`openai`, `anthropic`, `gemini`, `ollama`):**
- What's not tested: HTTP payload construction, error handling, secret redaction on transport errors, and response parsing across all four non-mock providers.
- Files: `src/remediation/provider/openai.rs`, `src/remediation/provider/anthropic.rs`, `src/remediation/provider/gemini.rs`, `src/remediation/provider/ollama.rs`
- Risk: API contract mismatches or regressions in provider HTTP clients go undetected because CI only exercises `MockProvider`.
- Priority: High

**GitHub REST API & `gh` CLI Dispatch in `execute_git_dispatch`:**
- What's not tested: Direct execution of `git push`, `gh pr create`, and the `ureq` GitHub REST API fallback (`https://api.github.com/repos/{repo_slug}/pulls`) in `execute_git_dispatch`.
- Files: `src/report/pr.rs`, `src/cli/pr.rs`
- Risk: `tests/integration/test_pr_generation.rs` validates dry-run plan generation, `PULL_REQUEST.md`, and `gh_pr.sh` script output, but does not test `execute_git_dispatch` against a local bare remote or mock HTTP server.
- Priority: Medium

**Small Per-CWE Sample Sizes in Held-Out Evaluation Slices (RESOLVED - Issue #12):**
- Resolution: Expanded `eval/data/sample_diversevul.jsonl` and `eval/data/sample_primevul.jsonl` from low-sample strata ($n \le 4$) to 720 samples each ($n=40$ vulnerable and $n=40$ safe samples per covered CWE across all 9 supported CWEs, satisfying $n \ge 39$).
- Verification: Statistical power analysis (`eval/harness.py power --margin 0.15 --fail-on-underpowered`) confirms 0 underpowered strata and Wilson half-width $\le \pm 0.044 \le \pm 0.150$. Automated test `test_held_out_dataset_slices_meet_sample_size_target` in `eval/tests/test_power.py` guards against regressions.

---

*Concerns audit: 2026-10-16*

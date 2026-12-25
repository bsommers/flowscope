# Flowscope Release Notes

## Unreleased

_No unreleased changes._

## Flowscope v0.5.0 Release Notes

**Release Version:** `v0.5.0`  
**Release Date:** December 25, 2026  
**License:** Apache-2.0  

---

## 🌟 Executive Summary

**Flowscope v0.5.0** (*Frontend Taint Fidelity, Real-World Ground Truth & Opt-in LLM Triage*) carries taint through the Python, JavaScript/TypeScript, and Go handler constructs covered by a new 60-probe CI gate, makes framework request objects the default taint source, brings the Go and JavaScript/TypeScript rule packs to parity with Python on CWE-020/434/502/918, parallelizes the engine, regenerates every published synth-corpus number from a re-derivable pipeline, adds 24 pinned real-CVE files as ground truth, and adds an opt-in, cached, local-first `flowscope llm` layer. `flowscope scan` stays air-gapped and makes no model call. See [`CHANGELOG.md`](CHANGELOG.md) for the full list.

> **Reading the numbers:** This release re-baselined its published figures, and some went down. On the expanded synth corpus (`bsommers/synth@3e4e66f`, 495 gold findings, was 207) pooled synth precision is 0.7702 (was 0.6923) and pooled synth recall is 0.3657 (was 0.5217). On the 24 real-CVE files, pooled precision is 0.0465 and recall is 0.0833. Scans default to `--source-mode framework`; the synth and real-CVE figures are measured with `--source-mode all-params`.

## 🔧 Highlights

- **Frontend taint fidelity & 60-probe gate (`FRONT-01`..`FRONT-05`)**: Python, JavaScript/TypeScript, and Go now carry taint through `elif`, `while`, `+=`, `str.join`, `list.append`, lambdas, and `match`; `try`/`catch`, `await`, `for…of`, ternaries, closures, and `switch`; and Go `switch`/`select`, func literals, `range`, and compound assignment. Unknown expressions and statements propagate child taint instead of dropping it. The probe gate (`tests/contract/probe_gate.rs`) is Python 24/24, JavaScript 20/20, Go 16/16. `subprocess.check_output` matches a tainted argument list without `shell=True`.
- **Engine latency (`FRONT-06`)**: `RuleSet::active_taint_cwes()`, per-CWE `RuleIndex` bucketing, and `rayon` parallel parsing and propagation cut release-binary median latency 2.1×–7.0×: `tests/fixtures/interprocedural/` 15.97 ms → 7.47 ms, the 60-probe suite 74.52 ms → 17.63 ms, `tests/fixtures/corpus/` 167.37 ms → 26.80 ms, and the 242–331-file synth corpora 380–537 ms → 54.5–200.1 ms.
- **Framework sources (`MODEL-01`..`MODEL-05`)**: `flowscope scan` and `flowscope fix` default to `--source-mode framework`. Request objects from Flask, Django, FastAPI, Express, Koa, `net/http`, and gin seed taint. A bare parameter does not, unless you pass `--source-mode all-params`. CWE-079 no longer flags a plain file `write` or a bare helper. Private helpers stay quiet; a public caller still reports the flow when tainted data reaches the call. See [`VISIBILITY_MODEL.md`](VISIBILITY_MODEL.md).
- **Rule packs (`RULE-01`..`RULE-03`)**: Go and JavaScript/TypeScript now have CWE-020, CWE-434, CWE-502, and CWE-918 rules. Go also has CWE-094. Python CWEs with no rule in a language are listed in that language's `unsupported.txt`, and a parity test fails when a Python CWE has neither a rule nor a marker.
- **Synth corpus expansion & rescore (`SYNTH-01`, `SYNTH-02`)**: Each of the five framework mirrors has 39 vulnerable and 39 safe samples, and Python, JavaScript, TypeScript, and Go each have the eight-pair matrix across the nine taint CWEs. Rescored at `bsommers/synth@3e4e66f` with `--source-mode all-params`: pooled TP/FP/FN/TN 181/54/314/390, synth precision 0.7702, recall 0.3657, F1 0.4959, MCC +0.2813 (Python P 0.8267 / R 0.5082, JavaScript 0.7667 / 0.3770, TypeScript 0.7797 / 0.3770, Go 0.6585 / 0.2093).
- **Real-CVE ground truth (`TRUTH-01`..`TRUTH-05`)**: `eval/data/real_cve/` pins 24 vulnerable/fixed files (6 each for Python, Go, JavaScript, and TypeScript, all permissively licensed). They are scored by `flowscope compare --score-flow-aware`, the one matcher shared by `eval/` and the Rust report code, and two scoring runs are byte-identical. Pooled result with `--source-mode all-params`: precision 0.0465, recall 0.0833, MCC −0.7879.
- **Opt-in LLM layer (`LLM-01`..`LLM-06`, `MODEL-06`)**: `flowscope llm verdict` caches a verdict by finding, code context, model, and prompt version. `flowscope llm mine` writes a reviewable YAML spec that the rule loader ignores until the `flowscope-mined-unreviewed: true` marker is removed. `flowscope llm detect` covers authorization-family CWEs (`862`, `863`, `306`, `287`, `269`, `352`, `276`), and `flowscope llm triage` annotates SARIF results without deleting any. The default provider is local Ollama. OpenAI, Anthropic, and Gemini send the prompt off the machine only when you select them. Measured with local Ollama (`qwen2.5-coder:7b`): `9/14` (`0.6429`) detection rate on the 14 Python gold auth findings at precision `0.2571`; on the earlier `n=6` real-CVE feasibility set, triage moved precision `0.1667 -> 0.1818` with no recall loss. See [`LLM.md`](LLM.md).
- **Re-derivable numbers & honesty gates (`BASE-01`..`BASE-04`)**: `eval/bench_summary.py` and `eval/bench_render.py` regenerate the README and benchmark-report figures from `eval/results/bench-summary.json`. `check-claims` rejects unqualified benchmark claims, `scripts/check_planning_sync.sh` and `scripts/check_version_sync.sh` keep planning docs and version literals consistent, and `scripts/reproduce_baseline.sh` reruns the baseline end to end.
- **Security**: Removed third-party scanner dumps from `eval/results/` and hardened the GitHub Actions workflows: read-only tokens except the release publish job, third-party actions pinned to commits, and no fork pull-request builds on the self-hosted runner.

---

## Flowscope v0.4.6 Release Notes

**Release Version:** `v0.4.6`  
**Release Date:** November 2, 2026  
**License:** Apache-2.0  

---

## 🌟 Executive Summary

**Flowscope v0.4.6** delivers statistical power & stability verification (`flowscope-eval power` / `stability`), end-to-end Matthews Correlation Coefficient (`MCC`) and True Negative (`TN`) reporting across `flowscope compare` and the evaluation harness, 720-sample held-out DiverseVul and PrimeVul benchmark slices ($n \ge 39$ per CWE stratum), Phase 1 Synth corpus statistical power expansion across all 12 core languages ($n_{\text{vuln}} \ge 39, n_{\text{safe}} \ge 39$), polyglot fixture syntax/compilation CI gating (`scripts/audit_compilation.sh`), and official vector branding assets (`assets/`). See [`CHANGELOG.md`](CHANGELOG.md) for the full list.

> **Correction (2026-11-19):** The sample PrimeVul/DiverseVul files referenced below (`eval/data/sample_primevul.jsonl`, `eval/data/sample_diversevul.jsonl`) are template-generated **synthetic smoke data**, not real held-out CVE data. The 100% precision/recall observed on them has no real-world meaning; real-CVE ground truth is planned in Phase 7 of milestone `v0.5.0`. See [`eval/data/README.md`](../eval/data/README.md).

## 🔧 Highlights

- **Phase 1 Synth Corpus Statistical Power Expansion ($n_{\text{vuln}} \ge 39, n_{\text{safe}} \ge 39$)**: Expanded structurally distinct negative controls and Solidity interprocedural/cross-file depth samples across `python`, `go`, `java`, `typescript`, `php`, `javascript`, and `solidity` so all 12 core languages meet $n \ge 39$ ($923/923$ fixtures passing `scripts/audit_compilation.sh`).
- **End-to-End Matthews Correlation Coefficient (MCC) Across Benchmarking & Reporting**: Added `TN` and `MCC` calculation and rendering across `flowscope compare` (`src/report/compare.rs` text, Markdown, HTML), `flowscope-eval power` (`eval/power.py`), `scripts/run_benchmark.sh`, `docs/BENCHMARK_REPORT.md`, and `README.md`.
- **Synth Corpus Statistical Power Expansion Plan (`docs/SYNTH_CORPUS_EXPANSION_PLAN.md`)**: Authored a 5-dimensional structural diversity plan (synchronized with `synth/docs/CORPUS_EXPANSION_PLAN.md`) to expand language negative controls, `solidity` and framework mirrors, and per-CWE strata to $n \ge 39$ without duplicating weakness patterns.
- **Held-Out Benchmark Slices Expansion (#12)**: Expanded held-out vulnerability datasets (`eval/data/sample_diversevul.jsonl` and `eval/data/sample_primevul.jsonl`) to 720 samples each ($n \ge 39$ per covered CWE stratum), achieving Wilson score interval half-widths $\le \pm 0.044$ per CWE stratum (every stratum observed at 40/40, i.e. 100% recall and 0 false positives; the bound widens as recall drops, up to ±0.148 at 20/40) (exceeding the target margin of $\le \pm 0.150$ at $\alpha = 0.05$) with zero underpowered strata under `flowscope-eval power`.
  > **Correction (2026-11-19):** These sample files are **synthetic smoke data**, not real held-out CVE data; 100% precision/recall on them has no real-world meaning (real-CVE ground truth arrives in `v0.5.0` Phase 7; see [`eval/data/README.md`](../eval/data/README.md)).
- **High-Tech Branding Assets & GitHub About Metadata**: Created official cybernetic vector logo, icons (multi-res 16px–512px, favicon.ico), and OpenGraph hero banner in `assets/`. Added `docs/GITHUB_ABOUT.md` reference and synchronized GitHub repository About descriptions, homepage URLs, and topics across both `bsommers/flowscope` and `nonontic/flowscope`.
- **Corpus compilation & syntax validation CI gate (#13)**: `scripts/audit_compilation.sh` validates all polyglot fixtures in `tests/fixtures/` (`.py`, `.js`, `.ts`, `.go`, `.c`) with explicit bypass for intentional test fixtures, integrated into `.github/workflows/bench.yml`.
- **Statistical power & stability analysis in the eval harness (#15)**: `python3 eval/harness.py power --report <report.json>` prints Wilson 95% intervals, recall MDE, and required sample size per CWE, flagging underpowered strata. `python3 eval/harness.py stability --csv <file>` reports coefficient of variation per measurement column. See [`CLI_REFERENCE.md`](CLI_REFERENCE.md#13-evaluation-harness-flowscope-eval).

---

## Flowscope v0.4.5 Release Notes

**Release Version:** `v0.4.5`  
**Release Date:** October 27, 2026  
**License:** Apache-2.0  

---

## 🌟 Executive Summary

**Flowscope v0.4.5** delivers complete cross-platform binary distribution and one-line installer coverage across **Windows, macOS (Apple Silicon & Intel), and Linux (`x86_64` & `aarch64`, glibc & static musl)** with cryptographic SHA-256 checksum verification. See [`CHANGELOG.md`](CHANGELOG.md) for the full list.

## 🔧 Highlights

- **Native Windows PowerShell Installer (`scripts/install.ps1`)**: Windows users can install Flowscope in one command (`irm https://raw.githubusercontent.com/bsommers/flowscope/master/scripts/install.ps1 | iex`) with automatic SHA-256 verification and User `PATH` registration.
- **SHA-256 Checksum Verification in `scripts/install.sh`**: The Unix/macOS installer now downloads and verifies `.sha256` digests (`sha256sum` / `shasum -a 256`) prior to binary extraction.
- **8-Target Cross-Platform Release Packaging (`scripts/package_release.sh --all-targets`)**: Builds and packages release bundles for `x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-gnu`, `aarch64-unknown-linux-musl`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-pc-windows-gnu`, and `x86_64-pc-windows-msvc` via `cargo-zigbuild` and publishes all 18 assets across both GitHub remotes.
- **Hardened GitHub Actions Release Pipeline (`.github/workflows/release.yml`)**: Migrated off the retired `macos-13` runner and Docker-in-Docker `cross` onto `macos-latest` and `cargo-zigbuild`.

---

## Flowscope v0.4.4 Release Notes

**Release Version:** `v0.4.4`  
**Release Date:** October 22, 2026  
**License:** Apache-2.0  

---

## 🌟 Executive Summary

**Flowscope v0.4.4** is a patch release that fixes the 15 issues from the v0.4.3 post-release code review, plus a `fix --apply` file-corruption bug found by the coverage audit. It also adds an MCC score to the evaluation harness (#14) and makes `cargo test` pass on a fresh clone (#16). See [`CHANGELOG.md`](CHANGELOG.md) for the full list.

## 🔧 Highlights

- **`flowscope fix --apply` no longer corrupts files with several findings**: Previously the second patch in a file could overwrite an unrelated line and leave the sink vulnerable while reporting success. Each patch now checks that its target line is unchanged before writing, failed patches make the command exit `1`, and CRLF line endings are kept.
- **Remediation can't be fooled by suppression comments**: `flowscope fix` verification now ignores `# nosec`, `# noqa` and `# flowscope: ignore` in both its baseline and its re-scan. A patch that only silences a finding is rejected, and an existing unrelated suppression no longer blocks a genuine fix. A malformed LLM reply now costs one attempt instead of ending the run.
- **No more missed cross-file findings**: Receiver-method and constructor calls are now call-graph edges, so results no longer depend on file sort order. Warm cache runs match cold ones when another file's class, DTO or the rule set changes. TS/JS imports of dotted modules (`./create-user.dto`, `./cmd.util`) resolve.
- **Files with syntax errors are scanned again**: JS/TS/Go parsing is error-tolerant again, so `// @flow` files and files mid-edit in the LSP keep their findings.
- **Stricter configuration**: A custom `FLOWSCOPE_RULES_DIR` that doesn't exist is now an error instead of silently loading the embedded packs. A missing custom `FLOWSCOPE_INVARIANTS_DIR` prints a warning and skips invariant rules.
- **Faster scans**: Whole-program indices are built once per scan and cross-file lookups are hashed, and the LSP summary cache is pruned.
- **Correct ATT&CK names**: CWE-327 → T1557 Adversary-in-the-Middle, CWE-798 → T1552 Unsecured Credentials.
- **Evaluation and clean-clone tests**: The evaluation harness now reports the Matthews correlation coefficient (MCC) per CWE and overall (#14). Benchmark corpus fixtures are tracked under `tests/fixtures/corpus/`, so `cargo test` passes on a fresh clone without the external synth corpus (#16).

---

## Flowscope v0.4.3 Release Notes

**Release Version:** `v0.4.3`  
**Release Date:** October 16, 2026  
**License:** Apache-2.0  

---

## 🌟 Executive Summary

**Flowscope v0.4.3** completes the **P0–P3 Architectural Remediation, Polyglot Extensibility & Standalone Packaging** milestone. This release unifies the core `ScanPipeline`, decomposes the taint propagation engine around `WorldIndex`, introduces Tarjan SCC topological summary convergence, embeds all 28 default YAML rule packs and MITRE taxonomy mappings directly into the binary for zero-config standalone execution, and extends class hierarchy, receiver method, and TypeScript DTO schema resolution across file boundaries.

---

## 🚀 Key Highlights & New Capabilities

### 1. Standalone Binary Rule & MITRE Embedding (`EXT-01`)
- **Compile-Time Embedded Catalog (`src/rules/embedded.rs`)**: All 28 default YAML rule packs (`rules/python/`, `rules/javascript/`, `rules/go/`, `rules/invariants/`) and `rules/mappings/mitre.json` are embedded into the compiled binary via `include_str!`.
- **Zero-Configuration Execution Anywhere**: `flowscope scan`, `flowscope lsp`, `flowscope coverage`, and `flowscope pr` automatically fall back to the embedded catalog when invoked outside a repository checkout while preserving filesystem override priority when `--models-dir` or local `rules/` directories are present.

### 2. Cross-File Class Hierarchy, Receiver & TypeScript DTO Resolution (`EXT-02`)
- **Polyglot Module & Import Resolution**: `NamingEnvironment` resolves relative and package imports across `.py`, `__init__.py`, `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `index.*`, and `.go` files.
- **Cross-File Class & DTO Propagation**: `ClassHierarchyIndex`, `ClassIndex`, and `ClassSchemaIndex` resolve imported base classes, receiver methods, constructors, and nested DTO schemas across file boundaries.
- **TypeScript DTO & Decorator Extraction**: `src/ir/javascript.rs` extracts typed class property declarations, `interface` definitions, `type` aliases, and NestJS/Angular parameter decorators (`@Body() dto: CreateUserDto`) for automated entrypoint taint seeding.

### 3. Engine Modularization & Topological SCC Performance (`PIPE-01`, `MOD-01`, `MOD-02`, `PERF-01`)
- **Unified `ScanPipeline` & `WorldIndex`**: Eliminated 4x duplicated scan setup across CLI, Fix, Remediation, and LSP, decomposed `src/engine/propagate/` into focused submodules, and replaced hardcoded CWE lists with dynamic `RuleSet::active_cwes()` discovery.
- **Tarjan SCC Topological Summary Convergence**: Bottom-up SCC ordering and precomputed `u64` structural IR hashes accelerate fixed-point summary convergence without heap-allocating debug strings.

### 4. Remediation, Sandbox & LSP Hardening (`SYNT-01`, `REMD-01`, `LSP-01`, `DRY-01`, `DRY-02`, `SNDX-01`)
- **Polyglot Syntax Gate & Structured LLM Patches**: Enforced Tree-sitter `root.has_error()` validation for JS/TS and Go candidate patches and added structured JSON patch parsing across OpenAI, Anthropic, Gemini, and Ollama providers.
- **Hardened Sandboxes & String-Aware Suppressions**: Preserved relative directory layouts in verification sandboxes, hardened `git clone` with `--` argument separators, unified string-aware inline comment suppression parsing, and capped LSP `Content-Length` allocations.

---

## Flowscope v0.4.2 Release Notes

**Release Version:** `v0.4.2`  
**Release Date:** September 29, 2026  
**License:** Apache-2.0  

---

## 🌟 Executive Summary

**Flowscope v0.4.2** brings **Empirical SAST Parity & Enterprise Scalability** — closing the detection gaps discovered during extensive comparative audits against Bandit and Semgrep on a private 35k-LOC Python service. This release delivers full Zip Slip archive traversal detection, structural keyword argument matching for subprocess command injection, robust AST traversal through `try` blocks and ternary expressions, dynamic interprocedural work budget scaling, and 100% reduction in false coverage gap notifications.

---

## 🚀 Key Highlights & New Capabilities

### 1. Archive Extraction & Zip Slip Detection (CWE-022)
- **Standard Library Extractors**: Direct detection of unvalidated archive member extractions via `tarfile.TarFile.extractall`, `tarfile.TarFile.extract`, `zipfile.ZipFile.extractall`, and `zipfile.ZipFile.extract`.
- **Python 3.12+ Data Filter Sanitizer**: Native awareness of Python 3.12's `filter="data"` / `filter="tar"` sanitizers, eliminating false positive alerts on secured archive extraction routines.

### 2. Structural Keyword Argument Matching (CWE-078)
- **Subprocess Shell Invocations**: Pattern matching extended to inspect dangerous keyword arguments, identifying `subprocess.Popen(..., shell=True)` and related variants (`call`, `check_call`, `check_output`) even when the command string origin is internal to execution frameworks.

### 3. Complete Python AST Control-Flow Traversal
- **Try/Except/Finally Support**: Full traversal of `try:` suites, ensuring critical security sinks embedded within exception handlers are never silently skipped.
- **Ternary Conditional Expressions**: Structural lowering of `A if C else B` expressions in the IR to guarantee uncorrupted taint flow across conditional variable assignments.
- **For Loop SSA Lowering**: Automatic lowering of `for ... in ...` statements to single-iteration `ForEach` loops.

### 4. Dynamic Worklist Scaling & Enterprise Fixpoint Convergence
- **100% Elimination of Coverage Gap Drops**: Interprocedural summary computation work budget dynamically scales based on workspace function and CWE volume (`max(1000, functions * 15 * cwes)`), resolving the 47,510 coverage drops on 35k LOC codebases.
- **CLI Flag `--work-budget`**: Users can manually adjust the iteration budget for massive multi-million LOC monorepos.

---

## Flowscope v0.4.1 Release Notes

**Release Version:** `v0.4.1`  
**Release Date:** September 14, 2026  
**License:** Apache-2.0  

---

## 🌟 Executive Summary

**Flowscope v0.4.1** introduces the **Automated GitHub PR Security Remediation Generator (`flowscope pr`)** — empowering developers and security teams to automatically transform static taint analysis findings into production-ready, peer-reviewable GitHub Pull Requests complete with verified AST/AI patches, multi-step taint provenance tables, multi-taxonomy citations, reproduction guides, and unit test suites.

---

## 🚀 Key Highlights & New Capabilities

### 1. Automated GitHub Pull Request Generation (`flowscope pr`)
- **End-to-End Autonomous Pipeline**: Scans local workspaces or remote Git URLs (via shallow ephemeral clones), isolates vulnerabilities, synthesizes verified remediation patches, and publishes GitHub Pull Requests via `gh` CLI or REST API (`GH_TOKEN`).
- **Flexible Execution Modes**:
  - Direct PR creation (`flowscope pr --create-pr`).
  - Standalone bash script generation (`flowscope pr --script gh_pr.sh`) for headless CI/CD execution.
  - Dry-run markdown and patch generation (`flowscope pr --dry-run` or `-o .flowscope/remediations/`).

### 2. Standards-Compliant PR Markdown Synthesis
- **GitHub Flavored Markdown (GFM)**: Rich PR bodies (`PULL_REQUEST.md`) structured with executive vulnerability summaries, target component details, and actionable remediation notes.
- **Step-by-Step Taint Dataflow Provenance**: Embedded tabular traces documenting exact `SOURCE -> PROPAGATE -> SINK` hops with file paths, line numbers, and symbol context.
- **Language-Specific Unit Test Synthesis**: Automatically crafts reproduction test scaffolding for Python (`pytest`), JavaScript (`jest`), and Go (`testing`), enabling developers to verify patches and prevent regressions before merging.

### 3. Authoritative Multi-Taxonomy Citations
- **5-Dimension Taxonomy Cross-References**: Every generated Pull Request cross-links findings across:
  1. Flowscope Canonical Rule Definitions
  2. MITRE Common Weakness Enumeration (CWE)
  3. MITRE Common Attack Pattern Enumeration and Classification (CAPEC)
  4. MITRE ATT&CK Enterprise Techniques
  5. MITRE ATLAS Adversarial Threat Matrix (AI / ML security)
  6. OWASP Top 10 Security Risks

### 4. Portable Batch Script Emission (`gh_pr.sh`)
- **POSIX-Compliant Batch Script**: Standalone script containing complete Git workflows: branch creation, unified patch application, commit emission, remote push, and `gh pr create` invocation with environment token fallback.
- **Headless CI/CD Ready**: Easily integrated into GitHub Actions, GitLab CI, or Jenkins pipelines without requiring Flowscope binary installation on PR dispatch runners.

### 5. Granular Remediation Control
- **Per-Finding PR Generation (`--per-finding`)**: Isolate distinct vulnerabilities into dedicated Git branches and discrete Pull Requests for granular team triage.
- **CWE Class Filtering (`--cwe`)**: Target specific vulnerability classes (e.g. `flowscope pr --cwe CWE-089` for SQL injection).
- **Custom Branch Naming & Targets**: Configure custom branch prefixes (`--branch-prefix`) and target base branches (`--base-branch`).

---

## Flowscope v0.4.0 Release Notes

**Release Version:** `v0.4.0`  
**Release Date:** September 11, 2026  
**License:** Apache-2.0  

---

## 🌟 Executive Summary

**Flowscope v0.4.0** brings three major leaps forward:
1. **Language Server Protocol (LSP 3.17) Daemon & Cursor / VS Code Extension**: Sub-15ms live keystroke taint linting and one-click quick-fixes directly in modern code editors.
2. **Asynchronous Event-Loop & Advanced Sanitizer Engine**: Full control-flow depth tracking across asynchronous task boundaries (`asyncio`, `Promises`, `goroutines`/channels) and resilience against flawed sanitizers.
3. **Automated Multi-Architecture Distribution**: Pre-compiled binaries for Linux (x86_64, aarch64, musl), macOS (Apple Silicon & Intel), and Windows, alongside an official Homebrew tap and universal one-line installer.

---

## 🚀 Key Highlights & New Capabilities

### 1. Robust Location-Independent Execution & Real-World Codebase Scanning
- **Executable Ancestor Path Resolution**: `flowscope scan` dynamically searches `current_exe()` ancestor paths to resolve default detection rules, MITRE mappings, and invariants when executed from any working directory.
- **Dependency & Cache Directory Pruning**: Built-in exclusion of non-source artifacts (`node_modules`, `venv`, `.venv`, `.git`, `build`, `target`, `dist`), preventing stack overflows and accelerating full repository scans.
- **Real-World Functional Test Suite**: Added `tests/integration/test_real_world_repositories.rs` to validate real production codebases (including `hivemq-metrics-extension`, `floppy-music`, `voicebox`, and `gods-eye-view`).

### 2. Real-Time IDE Security Linting via LSP (`flowscope lsp`)
- **Stdio JSON-RPC 2.0 / LSP 3.17 Daemon**: Embedded, high-performance daemon analyzing active editor buffers with zero disk writes.
- **Ultra-Low Keystroke Latency (< 15ms)**: Instant feedback on buffer updates (`textDocument/didChange`) without stalling editor responsiveness.
- **One-Click Quick-Fix Suppressions**: Context-aware code actions proposing inline `# flowscope: ignore[CWE-XXX]` (Python) and `// flowscope: ignore[CWE-XXX]` (JS/TS/Go) comment annotations.
- **Cursor & VS Code Extension**: First-class extension in [`editors/cursor-vscode`](../editors/cursor-vscode) with auto-managed daemon lifecycle and status bar diagnostics.
- **Universal Editor Support**: Ready-to-use configurations for Cursor, VS Code, Neovim (`nvim-lspconfig`), Zed, and Helix. *(See [LSP How-To Guide](LSP_HOWTO.md)).*

### 2. Asynchronous Event-Loop & Task Propagation (Phase 15)
- **Python `asyncio`**: Tracks taint across `asyncio.create_task`, `asyncio.gather`, `asyncio.ensure_future`, `asyncio.run`, `asyncio.to_thread`, and `loop.run_until_complete`.
- **JavaScript & TypeScript `Promise` Chains**: Models `.then()`, `.catch()`, and `.finally()` callback unwrapping and `Promise.all([p1, p2])` array handling.
- **Go Goroutines & Channels**: Captures asynchronous worker dispatch (`go worker(payload)`) and channel write/read dataflow (`ch <- payload; val := <-ch`).

### 3. Advanced Branch Guard Validation & Flawed Sanitizer Traps
- **Allowlist Containment Checks**: Neutralizes injection taint when validated via membership guards (`if x in ALLOWED:`, `ALLOWED.contains(x)`, `ALLOWED.has(x)`).
- **Anchored Regular Expressions**: Identifies valid input guards using anchored regex checks (`re.match`, `RegExp.test`, `regexp.MatchString`).
- **Flawed Sanitizer Filter Traps**: Preserves `CWE-022` path traversal vulnerabilities when insecure single-pass replacements (`replace("../", "")`) are detected.

### 4. Release Automation & Universal Installation
- **Universal One-Line Installer**:
  ```bash
  curl -sSL https://raw.githubusercontent.com/bsommers/flowscope/master/scripts/install.sh | bash
  ```
- **Official Homebrew Tap**:
  ```bash
  brew install nonontic/tap/flowscope
  ```
- **Automated Matrix Release Workflow**: GitHub Actions workflow automatically builds, archives, and computes SHA-256 checksums across 6 target platforms on release tags.

---

## 📦 Upgrading & Getting Started

To update existing installations:
```bash
# Via Universal Installer
curl -sSL https://raw.githubusercontent.com/bsommers/flowscope/master/scripts/install.sh | bash

# Via Homebrew
brew upgrade flowscope

# Via Cargo
cargo install --git https://github.com/bsommers/flowscope.git --force
```

To launch the real-time IDE daemon:
```bash
flowscope lsp
```

---

## 📚 Documentation & Links

- 📖 **[LSP Daemon How-To Guide](LSP_HOWTO.md)**: Editor configurations and setup.
- 📖 **[CLI Reference Manual](CLI_REFERENCE.md)**: All CLI commands, options, and flags.
- 🔄 **[CI/CD & Developer Integrations](INTEGRATIONS.md)**: GitHub Actions, pre-commit, and baseline gating.
- 📋 **[Full Changelog](CHANGELOG.md)**: Detailed commit-level change log.

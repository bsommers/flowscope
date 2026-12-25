# Flowscope Backlog & Strategic Pipeline

**Last Updated**: 2026-12-25  
**Current Release**: `v0.5.0`  
**Current Milestone**: `v0.6.0` (in progress — `LANG-01` Java frontend; `v0.5.0` shipped, see [`.planning/ROADMAP.md`](../.planning/ROADMAP.md))  
**Status**: Active Backlog & Strategic Roadmap  

---

## 1. Completed Milestones (Shipped in v0.3.0 through v0.4.6)

`v0.4.4–v0.4.6` shipped as point releases (2026-10-22 to 2026-11-02); see [`docs/CHANGELOG.md`](CHANGELOG.md) and [`.planning/ROADMAP.md`](../.planning/ROADMAP.md).

### Phase 9: Developer Tooling & Git / CI Integration (`v0.3.0`)
*Spec: [`specs/015-developer-tooling-and-git-integration`](specs/015-developer-tooling-and-git-integration/spec.md)*
- [x] **Native Pre-Commit Hook (`.pre-commit-hooks.yaml`)**: Zero-friction `pre-commit` integration with sub-second incremental scanning on staged `.py` files.
- [x] **Project Scaffolding CLI (`flowscope init`)**: Scaffolds `.flowscope/`, `.flowscope.yaml`, and custom model templates in `.flowscope/models/`.
- [x] **GitHub Action Workflow & SARIF CI Pipeline (`action.yml`, `.github/workflows/flowscope-scan.yml`)**: Automated PR/push scanning with SARIF upload to GitHub Code Scanning Alerts.
- [x] **Interactive Remediation & Auto-Patch CLI (`flowscope fix`)**: Inspects findings and applies sanitizers (`html.escape`, `shlex.quote`) or auth guards (`@permission_required`, `Depends()`).
- [x] **CI Strict Mode (`--fail-on-findings` / `--strict`)**: Clean exit-code control for automated build pipelines.

### Wave 1 & Wave 2 Precision Engine (`v0.3.1`)
*Plans: [`docs/improvement_plan_001.md`](docs/improvement_plan_001.md), [`docs/improvement_plan_002.md`](docs/improvement_plan_002.md)*
- [x] **SARIF Sink Result Aggregation**: Groups multi-path traces reaching the same physical sink line into a single SARIF `result` with nested `codeFlows`, eliminating duplicate findings.
- [x] **Scalar Type Neutralization**: Strongly-typed scalar expressions (`int`, `float`, `bool`, `uuid.UUID`) automatically neutralize injection taint for `CWE-089`, `CWE-078`, `CWE-079`, and `CWE-022`.
- [x] **Branch Predicate & Assertion Guards**: Evaluates validation checks (`assert x.isalnum()`, `if not path.startswith(...)`) in IR CFG to prune false positives along safe control-flow branches.
- [x] **Class Hierarchy & Mixin Resolution (MRO)**: Walks class inheritance trees to resolve security mixins (`PermissionRequiredMixin`, `LoginRequiredMixin`) for Django class-based views.

### Phase 12: Precision Engine Wave 3 (`v0.3.3`)
*Roadmap Option 1: [`docs/ROADMAP_OPTIONS.md`](docs/ROADMAP_OPTIONS.md)*
- [x] **Field-Sensitive & Key-Sensitive Taint Tracking**:
  - Models granular dictionary key assignments and subscript lookups (`data["vuln_key"]` vs `data["safe_key"]`) in [`src/engine/propagate.rs`](src/engine/propagate.rs), eliminating dictionary container over-tainting.
- [x] **Context-Sensitive Summary Specialization for Constant Flags**:
  - Dynamically specializes function summaries when callers pass literal boolean flags (e.g. `helper(val, sanitize=True)`), correctly routing taint through sanitized branches.
- [x] **Baseline Suppression Mode (`flowscope scan --baseline <sarif_file>`)**:
  - Ingests prior baseline SARIF results to filter known pre-existing findings and only fail CI on newly introduced vulnerabilities.
- [x] **Inline Comment Suppressions**:
  - Supports inline comment suppressions (`# flowscope: ignore[CWE-089]`, `# noqa: CWE-078`, `# nosec`) with flexible per-line or preceding/trailing line scoping.

### Wave 4: False Positive Elimination & Entrypoint Sourcing (`v0.3.4`)
*Plan: [`docs/improvement_plan_003.md`](docs/improvement_plan_003.md)*
- [x] **Entrypoint-Aware Parameter Sourcing**:
  - Suppressed standalone parameter taint generation on private internal helper functions (`_foo()`), pruning intra-module false positive noise by 93.5% (from 62 down to 4 FPs on benchmark) while preserving complete interprocedural propagation.
- [x] **Physical Sink Finding Deduplication**:
  - Aggregated multi-path findings sharing the same `(cwe_id, file, sink_line)` and attributed SARIF physical locations directly to the sink execution step.
- [x] **Fine-Grained Sink Specialization (CWE-022 vs CWE-434)**:
  - Differentiated file reading operations (`open(path, "r")` -> `CWE-022`) from upload write operations (`open(path, "wb")` -> `CWE-434`).
- [x] **Contextualized HTML Markup Return Sinks (CWE-079)**:
  - Restricted return-value sinks to HTML markup builders (`<...>`, `<h1>`, `<html>`) and added `response.write()` method sink support.
- [x] **Multi-Variable Guard Predicate Invalidation**:
  - Enhanced guard evaluation to clear taint from all upstream parameters and dependent variables along guarded control-flow paths.

### Phase 16: Interactive Self-Contained HTML Dashboard (`v0.3.5`)
*Spec: [`specs/016-interactive-html-dashboard`](specs/016-interactive-html-dashboard/spec.md)*
- [x] **Native Rust Dashboard Renderer (`--format html`)**:
  - Implemented `src/report/html.rs` rendering self-contained, air-gapped HTML security dashboards with zero external CDN dependencies.
- [x] **Report Conversion Subcommand (`flowscope report <sarif> --format html`)**:
  - Converts any valid Flowscope SARIF document into an interactive HTML dashboard.
- [x] **Executive Summary KPI Cards & Real-Time Search**:
  - Embedded client-side live search, severity dropdown filtering, CWE filtering, and expandable taint dataflow timelines.
- [x] **MITRE ATT&CK & CAPEC Taxonomy Matrix**:
  - Visual matrix and interactive badges linking findings directly to MITRE attack techniques.

### Phase 17: Unified Coverage Matrix, Multi-Scanner Benchmark Suite & Visual Reporting (`v0.3.5`)
*Spec: [`specs/017-coverage-matrix-and-scanner-benchmarks`](specs/017-coverage-matrix-and-scanner-benchmarks/spec.md)*
- [x] **Language vs. CWE Coverage Heatmap (`flowscope coverage`)**:
  - Full Language $\times$ CWE / ATT&CK / CAPEC matrix with rule counts (sources, sinks, sanitizers, invariants) and propagation depth tags.
  - Multi-format output (`--format html|markdown|json`).
- [x] **Multi-Scanner Comparative Benchmark Suite (`flowscope compare`)**:
  - Pre-compiled empirical dataset across 7 scanners (Flowscope, Bearer, Bandit, Semgrep, CodeQL, gosec, flawfinder) and 15 configurations.
  - Embedded SVG scatter plots (Precision vs Recall), depth resilience bar charts, and speedup log charts.
- [x] **Unified Interactive HTML Dashboard with Tab Navigation**:
  - Embedded `[ 🛡️ Findings Explorer ]`, `[ 🗺️ Coverage Matrix ]`, and `[ 🏆 Benchmark Comparison ]` tabs.
  - Print / PDF export styling via `@media print`.

### Phase 18: Remote Git URL Ingestion & Sandboxed Repository Scanning (`v0.3.5`)
*Spec: [`specs/018-remote-git-url-ingestion-and-sandboxed-scanning`](specs/018-remote-git-url-ingestion-and-sandboxed-scanning/spec.md)*
- [x] **Native Remote Git Ingestion (`flowscope scan <GIT_URL>`)**:
  - Direct scanning of public/private Git URLs (HTTPS, SSH, git protocol, or `file://`).
  - Ephemeral shallow cloning (`git clone --depth 1`) in an isolated temporary directory sandbox.
  - Branch, tag, or commit reference selection (`--ref <branch|tag|sha>`) and subfolder targeting (`--subpath <dir>`).
  - Automatic RAII drop cleanup (`ClonedRepoSandbox`) ensuring 0 leftover filesystem artifacts.
### Phase 19: Production Framework Model Packs Expansion (`v0.3.5`)
*Spec: [`specs/019-production-framework-model-packs-expansion`](specs/019-production-framework-model-packs-expansion/spec.md)*
- [x] **SQLAlchemy 2.0 ORM & Core Model Pack (`rules/python/sqlalchemy.yaml`)**:
  - Sinks: `session.execute(text(...))`, `conn.execute()`, `engine.execute()`, raw `select().where()`.
  - Sanitizers: bound parameters, `bindparam()`, parameterized queries.
- [x] **Flask Ecosystem Model Pack (`rules/python/flask.yaml`)**:
  - Sources: `request.args`, `request.form`, `request.values`, `request.get_json()`, `request.cookies`, `request.headers`, `request.data`, `request.files`.
  - Sinks: `render_template_string` (SSTI / `CWE-094`), `redirect` (Open Redirect / `CWE-601`), `send_file` (Path Traversal / `CWE-022`).
  - Sanitizers: `werkzeug.utils.secure_filename` (`CWE-022`, `CWE-434`), `markupsafe.escape` (`CWE-079`), `url_for` (`CWE-601`).
- [x] **Unsafe Deserialization Expansion (`rules/python/cwe-502.yaml`)**:
  - Sinks: `yaml.load`, `yaml.unsafe_load`, `pickle.load(s)`, `shelve.open`, `marshal.load(s)`, `jsonpickle.decode`.
  - Sanitizers: `yaml.safe_load`.
- [x] **Cryptographic Invariants & Keyword Exemption (`rules/invariants/cwe-327.yaml`)**:
  - Invariants: Weak hash and cipher usage (`hashlib.md5`, `hashlib.sha1`, `Crypto.Cipher.DES`, `Crypto.Cipher.ARC4`).
  - Engine: Automatic policy exemption when `usedforsecurity=False` is passed as a keyword argument.

### Phase 20: Multi-Language Frontend Expansion (JavaScript & TypeScript) (`v0.3.5`)
*Spec: [`specs/020-multilanguage-frontend-javascript-typescript`](specs/020-multilanguage-frontend-javascript-typescript/spec.md)*
- [x] **Tree-Sitter JavaScript & TypeScript Adapters**:
  - Direct IR parsing for `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, and `.tsx` files via `tree-sitter-javascript` (0.25.0) and `tree-sitter-typescript` (0.23.2).
  - Handles function declarations, arrow functions, class methods, variable declarators, template literal interpolations, CommonJS `require()`, ES modules `import`, and inline comment suppressions.
- [x] **Framework Route Synthesizers**:
  - Express.js route detection (`app.get`, `app.post`, `router.*`).
  - Next.js API route detection (`pages/api/*`, `app/api/*`).
- [x] **JavaScript & TypeScript Security Model Packs (`rules/javascript/`)**:
  - Sinks and sanitizers for `CWE-078` (Command Injection), `CWE-089` (SQL Injection), `CWE-079` (XSS), `CWE-094` (Code Injection), `CWE-022` (Path Traversal).
  - Source models for Express (`req.query`, `req.body`, `req.params`, `req.headers`, `req.cookies`, `res.redirect`) and Next.js (`req.query`, `req.body`, `req.cookies`, `NextResponse.redirect`).
- [x] **Polyglot Monorepo & Multi-Language Scanning**:
  - Unified multi-language repository scanning producing cross-language findings in SARIF, HTML dashboard, and coverage matrices.

### Phase 13: AI Remediation Coordinator & Autonomous Patch Generation (`v0.3.5`)
*Spec: [`specs/021-ai-assisted-code-remediation`](specs/021-ai-assisted-code-remediation/spec.md)*
- [x] **Isolated Sub-Graph Patch Generation**:
  - Extract minimal source-to-sink context slices for external LLM coordinators across Python, JavaScript, and TypeScript.
- [x] **Deterministic Re-Verification Loop & Auto-Retry**:
  - Multi-round sandbox verification evaluating candidate patches, syntax gates, and proving vulnerability elimination before export.
- [x] **Interactive CLI Wizard & SARIF v2.1.0 `result.fixes`**:
  - Interactive terminal patch viewer and automated `.patch` / SARIF fix artifact generation.

### Phase 11: Multi-Language Backend Frontend (Go) (`v0.3.5`)
*Spec: [`docs/superpowers/specs/2026-09-10-golang-frontend-design.md`](docs/superpowers/specs/2026-09-10-golang-frontend-design.md)*
- [x] **Tree-Sitter Go Adapter (`src/ir/golang.rs`)**:
  - AST-to-IR translation for `.go` source files (`tree-sitter-go` 0.25.0).
  - Handles package declarations, import blocks with aliases, top-level functions, receiver methods, short variable declarations (`:=`), string formatting (`fmt.Sprintf`), binary ops, and comment suppressions.
- [x] **Go Framework Route Synthesizers & Sources**:
  - Standard library `net/http` (`http.HandleFunc`, `r.URL.Query().Get`, `r.FormValue`, `r.Body`, `w.Write`, `http.Redirect`).
  - Web router & framework models: **Gin** (`c.Query`, `c.Param`, `c.PostForm`, `c.Redirect`), **Chi** (`chi.URLParam`), **Fiber** (`c.Params`, `c.Query`), **Echo** (`c.QueryParam`, `c.Param`).
- [x] **Go Security Model Packs (`rules/go/`)**:
  - Sinks and sanitizers for `CWE-089` (database/sql, GORM), `CWE-078` (os/exec), `CWE-022` (os.Open, os.ReadFile, filepath.Clean), `CWE-079` (html/template, unescaped writes), `CWE-601` (http.Redirect).
- [x] **Polyglot Monorepo Scans & Coverage Matrix**:
  - Unified multi-language scanning supporting mixed Python + TypeScript + Go repositories.
  - Active Go support registered in `flowscope coverage` and reporting dashboards.

### Phase 21: Pure-Rust Multi-Page PDF Security Report Generator (`v0.3.5`)
*Spec: [`docs/superpowers/specs/2026-09-10-multipage-pdf-dashboard-design.md`](docs/superpowers/specs/2026-09-10-multipage-pdf-dashboard-design.md)*
- [x] **Zero-External-Dependency PDF 1.4 Vector Engine (`src/report/pdf.rs`)**:
  - Standalone pure-Rust PDF builder implementing standard Type 1 fonts (`Helvetica`, `Helvetica-Bold`, `Courier`, `Courier-Bold`), vector shapes, card layouts, and cross-reference table/trailer generation.
  - Automatic dynamic pagination with running header/footer tracking (`Page X of Y`).
- [x] **3-Tier Comprehensive Security Report Layout**:
  - **Tier 1 (Executive Summary & KPIs)**: Dark brand header, target scope card, 4-card metric grid (Criticals, Warnings, Classes, Multi-hop Traces), and empirical multi-scanner benchmark lead metrics.
  - **Tier 2 (Paginated Findings Explorer)**: Finding cards with severity badges, source locations, descriptions, and step-by-step boxed taint dataflow provenance traces (`SOURCE -> PROPAGATE -> SINK`).
  - **Tier 3 (Coverage & MITRE Taxonomy Reference)**: Multi-language security support matrix and CWE-to-CAPEC/ATT&CK mapping tables.
- [x] **CLI & SARIF Ingestion (`flowscope scan --format pdf` & `flowscope report <sarif> --format pdf`)**:
  - Seamless generation directly from live scans or conversion from existing SARIF v2.1.0 output files to stdout or `-o <file.pdf>`.

### Phase 14: Comprehensive MITRE ATT&CK, CAPEC & ATLAS Taxonomy Expansion (`v0.3.5`)
*Spec: [`specs/002-capec-attack-annotation`](specs/002-capec-attack-annotation/spec.md)*
- [x] **Full-Spectrum 26-CWE Taxonomy Catalog (`rules/mappings/mitre.json`)**:
  - Complete mapping across all 26 recognized CWEs to CAPEC attack patterns and MITRE ATT&CK techniques with zero missing entries.
- [x] **MITRE ATLAS AI Security Threat Matrix Integration (`AML.T0051`, `AML.T0010`)**:
  - First-class taxonomy support for adversarial machine learning and AI threat vectors mapped to Code Injection (`CWE-094`) and Insecure Deserialization (`CWE-502`).
- [x] **Invariant Rule for Missing Authentication (`CWE-287` in `rules/invariants/cwe-287.yaml`)**:
  - Rule catalog expansion for policy checks on unauthenticated endpoint definitions.
- [x] **Strict SARIF v2.1.0 Taxonomy Indexing & Rule Relationships**:
  - Conforms to SARIF specifications by registering 4 taxonomies in `runs[0].taxonomies`, `driver.supportedTaxonomies` with strict 0-based indices (0=CWE, 1=CAPEC, 2=ATT&CK, 3=ATLAS), rule `relationships`, `properties.tags`, and accurate `result.taxa`.
- [x] **Multi-Page PDF Finding Card Taxa Badges & Uncapped Matrix Pagination**:
  - Renders inline badge pills (`[CAPEC-XXX]`, `[TXXXX]`, `[AML.TXXXX]`) directly on individual finding cards in PDF reports and un-caps the Tier 3 Taxonomy Alignment Table to render all 26 CWEs across paginated pages with continuation headers.
- [x] **Interactive HTML Dashboard ATLAS Badges & Coverage Matrix Integration**:
  - Interactive `.atlas-badge` pills linking to `https://atlas.mitre.org/techniques/` on finding cards, alongside 5-column coverage matrix heatmap integration.

### Phase 15: Asynchronous Event-Loop Dataflows & Advanced Sanitizer Resilience (`v0.4.0`)
*Spec: [`docs/superpowers/specs/2026-09-11-async-event-loop-and-sanitizers-design.md`](docs/superpowers/specs/2026-09-11-async-event-loop-and-sanitizers-design.md)*
- [x] **Asynchronous Event Loops & Task Dispatch (Python, JS/TS, Go)**:
  - Python: `asyncio.create_task`, `asyncio.gather`, `asyncio.ensure_future`, `asyncio.run`, `asyncio.to_thread`, `loop.run_until_complete`.
  - JS/TS: `.then()` / `.catch()` / `.finally()` callback unwrapping and `Promise.all` collection handling.
  - Go: `go func(...)` asynchronous dispatch and channel write/read dataflow (`ch <- x`, `y := <-ch`).
- [x] **Advanced Branch Guard Validation**:
  - Allowlist membership verification (`if x in ALLOWED:`, `ALLOWED.contains(x)`, `ALLOWED.has(x)`).
  - Anchored regex validation (`re.match`, `RegExp.test`, `regexp.MatchString`).
- [x] **Flawed Filter Trap Awareness**:
  - Verified incomplete single-pass replaces (`replace("../", "")`) retain `CWE-022` path traversal taint.

### Phase 22: Language Server Protocol (LSP) Live Linter Daemon & Cursor Plugin (`v0.4.0`)
*Spec: [`docs/superpowers/specs/2026-09-11-lsp-daemon-and-cursor-plugin-design.md`](docs/superpowers/specs/2026-09-11-lsp-daemon-and-cursor-plugin-design.md)*
- [x] **Native JSON-RPC 2.0 / LSP 3.17 Daemon (`flowscope lsp`)**:
  - Stdio-driven language server handling `initialize`, `shutdown`, `exit`, `textDocument/didOpen`, `textDocument/didChange`, `textDocument/didSave`, `textDocument/didClose`, and `textDocument/codeAction`.
- [x] **Sub-15ms Real-Time In-Memory Taint Analysis**:
  - In-memory document manager analyzing source buffers on keystrokes with zero disk writes.
  - Generates rich diagnostics with multi-step `relatedInformation` code flows.
- [x] **One-Click Quick-Fix Suppressions**:
  - Proposes inline suppression comments (`# flowscope: ignore[CWE-XXX]` or `// flowscope: ignore[CWE-XXX]`) via LSP code actions.
- [x] **Cursor & VS Code Extension (`editors/cursor-vscode`)**:
  - LanguageClient wrapper with status bar monitoring, automatic binary detection, and workspace scan commands.
- [x] **Editor Support Documentation**:
  - Ready-to-use configuration snippets for Cursor, VS Code, Neovim (`nvim-lspconfig`), Zed, and Helix.

### Phase 24: Automated GitHub PR Security Remediation Generator (`v0.4.1`)
*Spec: [`docs/superpowers/specs/2026-09-13-github-pr-remediation-generator-design.md`](superpowers/specs/2026-09-13-github-pr-remediation-generator-design.md)*  
*Plan: [`docs/superpowers/plans/2026-09-13-github-pr-remediation-generator.md`](superpowers/plans/2026-09-13-github-pr-remediation-generator.md)*
- [x] **CLI Subcommand & Argument Parser (`flowscope pr`)**:
  - Top-level `flowscope pr` subcommand with target path / Git URL support, output directory selection, script emission, `--create-pr`, `--dry-run`, `--per-finding`, and `--cwe` filtering.
- [x] **Standards-Compliant PR Markdown Synthesis (`src/report/pr.rs`)**:
  - Synthesizes GitHub Flavored Markdown PR bodies (`PULL_REQUEST.md`) with executive summaries, affected files, risk levels, and source-to-sink dataflow provenance tables (`SOURCE -> PROPAGATE -> SINK`).
- [x] **Authoritative Multi-Taxonomy Citation Engine**:
  - Deterministic taxonomy cross-referencing across Flowscope canonical rules, MITRE CWE, CAPEC attack patterns, MITRE ATT&CK enterprise techniques, MITRE ATLAS adversarial AI threats, and OWASP Top 10 categories.
- [x] **Actionable Unit Test Guide Synthesis**:
  - Synthesizes language-specific unit test scaffolding for Python (`pytest`), JavaScript (`jest`), and Go (`testing`) to verify patch correctness and prevent regressions.
- [x] **Standalone POSIX Batch Script Generator (`gh_pr.sh`)**:
  - Generates portable bash script orchestrating patch application, git branching, commit creation, and GitHub CLI / API dispatch with token authentication fallback for headless CI execution.
- [x] **Automated Git Branching & PR Dispatch (`src/cli/pr.rs`, `src/git/pr.rs`)**:
  - Automated branch management, patch application, commit emission, and direct Pull Request creation via `gh pr create` or GitHub REST API.

### Phase 25: Empirical SAST Parity & Enterprise Scalability (`v0.4.2`)
*Report: [`docs/comparative_audit_2026-09-28.md`](comparative_audit_2026-09-28.md)*  
*Plan: [`docs/improvement_plan_004.md`](improvement_plan_004.md)*

- [x] **Archive Extraction Sinks (Zip Slip / CWE-022)**:
  - Added `tarfile.TarFile.extractall`, `tarfile.TarFile.extract`, `extractall`, `extract`, `zipfile.ZipFile.extractall`, `zipfile.ZipFile.extract` to `rules/python/cwe-022.yaml` with Python 3.12+ `filter="data"` / `filter="tar"` sanitizer recognition.
- [x] **Structural Keyword Argument Sinks (`shell=True` for CWE-078)**:
  - Extended IR pattern matching with `keyword_args` support on `Pattern::Call` and added `subprocess.Popen(..., shell=True)`, `subprocess.run(..., shell=True)`, and subprocess helper sinks to `rules/python/cwe-078.yaml`.
- [x] **Dynamic Worklist Budget Scaling & Fixed-Point Convergence**:
  - Replaced chaotic hash-key lattice comparison with true security-fact lattice equality in `src/engine/summary.rs`, eliminating 47,510 false coverage gaps (reduced by 100% to 0 on the private 35k-LOC Python benchmark).
  - Scaled summary work budget dynamically by function and CWE count, added deduplication per function, and added `--work-budget` CLI flag to `flowscope scan`.
- [x] **Dynamic Transport & Scheme Audit Rules (SSRF / CWE-918)**:
  - Expanded `rules/python/cwe-918.yaml` with sinks for `urlopen` and `urllib.request.Request`.

### Phases 01–04: Architectural Remediation, Polyglot Extensibility & Standalone Packaging (`v0.4.3`)
*Review: [`docs/ARCHITECTURE_REVIEW.md`](ARCHITECTURE_REVIEW.md)*

- [x] **Pipeline Unification & Remediation Correctness (`PIPE-01`, `SYNT-01`, `REMD-01`, `LSP-01`)**:
  - Extracted unified `ScanPipeline` in `src/engine/pipeline.rs` across CLI, Fix, Remediation, and LSP; enforced Tree-sitter `root.has_error()` syntax validation for JS/TS and Go patches; implemented structured JSON patch parsing across all 4 LLM providers; hardened LSP polyglot rule loading and memory bounds.
- [x] **Engine Modularization & Algorithmic Performance (`MOD-01`, `MOD-02`, `PERF-01`)**:
  - Introduced `WorldIndex<'a>`, decomposed `src/engine/propagate/` into 7 focused submodules, replaced hardcoded `IN_SCOPE_CWES` with dynamic `RuleSet::active_cwes()`, and implemented Tarjan SCC topological summary convergence with precomputed `u64` IR hashes.
- [x] **DRY Consolidation & Sandbox Security Hardening (`DRY-01`, `DRY-02`, `SNDX-01`)**:
  - Unified string-literal-aware inline suppression comment parsing across Python, JS/TS, and Go; consolidated `src/report/pr.rs` MITRE lookups onto `rules/mappings/mitre.json`; preserved relative paths in verification sandboxes and enforced `--` argument separators in `src/git/mod.rs`.
- [x] **Compile-Time Embedded Rules & Cross-File Polyglot OO/DTO Resolution (`EXT-01`, `EXT-02`)**:
  - Embedded all 28 default YAML rule packs and `rules/mappings/mitre.json` into the binary (`src/rules/embedded.rs`) for standalone zero-config execution.
  - Extended `NamingEnvironment`, `ClassHierarchyIndex`, `ClassIndex`, and `ClassSchemaIndex` across file boundaries for Python, JS/TS, and Go imports, and added TypeScript `class`, `interface`, `type` alias, and decorator DTO schema extraction in `src/ir/javascript.rs`.

### Post-Release Code Review Fixes (`v0.4.4`)
*Review: [`.planning/reviews/CLAUDE_CODE_REVIEW_v0.4.3.md`](../.planning/reviews/CLAUDE_CODE_REVIEW_v0.4.3.md)*

- [x] **Correctness**: `fix --apply` line-drift and CRLF fixes (found by the [coverage audit](TEST_COVERAGE.md)), suppression-proof remediation verification, receiver/constructor SCC edges, context-hashed summary cache keys, dotted TS/JS module resolution, import-alias class binding, error-tolerant JS/TS/Go parsing, exact `N`/`N+1` suppression window, reported recursive-SCC caps, and corrected CWE-327/CWE-798 ATT&CK names.
- [x] **Performance**: Indices built once per scan (`PrebuiltIndices`, `BareClassIndex`) and pruned LSP summary cache.
- [x] **Hygiene**: Single rule-source resolver (a missing custom rules dir is an error), unused `WorldIndex` fields removed, absolute paths removed from docs.

### Cross-Platform Installers & Multi-Target Binary Distribution (`v0.4.5`)
*Guide: [`docs/DISTRIBUTION.md`](DISTRIBUTION.md)*

- [x] **Windows PowerShell Installer (`scripts/install.ps1`)**: Native one-line installer with SHA-256 verification (`Get-FileHash`) and automatic User `PATH` registration.
- [x] **Unix Installer SHA-256 Verification (`scripts/install.sh`)**: Cryptographic `.sha256` digest verification before extracting release archives.
- [x] **8-Target Cross-Platform Release Packaging (`scripts/package_release.sh --all-targets`)**: `cargo-zigbuild` multi-target packaging across Linux (`x86_64`/`aarch64`, `gnu`/`musl`), macOS (`aarch64`/`x86_64`), and Windows (`x86_64`), published across both GitHub remotes.

---

### Phase 23: Recall Expansion (58% -> 85%+) & Continuous Multi-Dimensional Benchmarking (`v0.4.3`)
*Spec: [`docs/superpowers/specs/2026-09-11-recall-expansion-and-continuous-benchmarking-design.md`](superpowers/specs/2026-09-11-recall-expansion-and-continuous-benchmarking-design.md)*  
*Plan: [`docs/superpowers/plans/2026-09-11-recall-expansion-and-continuous-benchmarking.md`](superpowers/plans/2026-09-11-recall-expansion-and-continuous-benchmarking.md)*

- [x] **Dimension 1: Language-Agnostic Collection & Comprehension SSA Lowering**:
  - Synthesizes single-iteration SSA loops in Tree-Sitter IR for list/dict/set comprehensions, `.map()`/`.filter()` transformations, and structured destructuring.
- [x] **Dimension 2: Field-Sensitive Class Instance Summaries (`self.*`, `this.*`)**:
  - Extends `FunctionSummary` with receiver `instance_state_in` and `instance_state_out` sets, tracking inter-method property mutations across sequential method calls on the same object and across file imports.
- [x] **Dimension 3: Ecosystem Rule Pack Expansion**:
  - Universal declarative YAML model packs for NoSQL (MongoDB, Redis), LDAP, template engines (Jinja2, Mako, Pug), XML parsers, and Cloud SDKs.
- [x] **Dimension 4: Class Hierarchy Analysis (CHA) & Interface Dispatch**:
  - Fast in-memory CHA resolving interface and base-class method invocations across candidate struct and class implementations (Go interfaces, Python ABCs, TypeScript interfaces) across module boundaries.
- [x] **Dimension 5: Automated Entrypoint & DTO Schema Inference**:
  - Automatic recursive field seeding for typed DTO parameters (Pydantic, dataclasses, Go structs, TypeScript interfaces/classes/decorators) across file boundaries.
- [x] **Dimension 6: Continuous Scoring Re-evaluation Engine**:
  - Automated benchmark regression harness asserting precision >= 85%, recall >= 85%, and latency < 25ms whenever new languages or features are introduced (Core Architectural Principle VI).

---

## 2. Active Feature Pipeline

- [x] **Milestone `v0.5.0` (shipped)**: Frontend Taint Fidelity, Real-World Ground Truth & Opt-in LLM Triage (Phases 5–12; see [`.planning/ROADMAP.md`](../.planning/ROADMAP.md)). Former Synth Corpus Expansion Phase 2–3 items were re-scoped into `v0.5.0` Phase 10.
  - [x] **Phase 5 (`BASE-01..04`, `FRONT-01`, `OPS-01`)**: Re-derivable `bench-summary` / `bench-render` scripts, `check-claims` guard, 60-probe CI gate, `SYNTH_TOKEN` + green `bench.yml` across both remotes.
  - [x] **Phase 6 (`FRONT-02..06`)**: `Expr::Other`/`Stmt::Other` child/nested propagation and Python/JS/Go lowering fixes raised the probe gate to `60/60` (Python `24/24`, JS `20/20`, Go `16/16`); pre-release engine parallelization & `RuleIndex` optimization reduced latency 2.1×–7.0× (`interprocedural` 7.47 ms, 60-probe suite 17.63 ms `<25 ms`; 242–331-file `synth@3e4e66f` corpora 54.5–200.1 ms).
  - [x] **Phase 7 (`TRUTH-01..05`)**: Shared `flowscope compare --score-flow-aware` matcher and deterministic `eval/real_cve.py` scoring expanded to 24 pinned CVEs (6 per language; `sample_size_too_small_for_headline: false`; pooled P=`0.0465`, R=`0.0833`, MCC=`-0.7879`).
  - [x] **Phase 8 (`RULE-01..03`)**: Go/JS/TS rules for CWE-020/434/502/918 (+ Go CWE-094), language × CWE matrix test, `subprocess.check_output` arg-list matching, Go taint-CWE recall `13/34 -> 27/34` (`0.4667 -> 0.5714` precision).
  - [x] **Phase 9 (`MODEL-01..05`)**: Framework-Aware Source/Sink Model. Scan and fix default to `--source-mode framework`. Synth rescore on `bsommers/synth@9e90d89a` with `--source-mode all-params`: pooled precision `0.6433 -> 0.6923`, recall `0.5314 -> 0.5217`, MCC `+0.1392 -> +0.2140`. Real-CVE feasibility sample (n=6) pooled precision `0.2857 -> 0.1667`, recall `0.3333` unchanged, MCC `-0.1627 -> -0.5000`.
  - [x] **Phase 10 (`SYNTH-01..02`)**: Synth corpus expansion in the gitignored checkout. Five framework mirrors are 39 vulnerable and 39 safe. Python, JavaScript, TypeScript, and Go have the eight-pair taint matrix. Pinned at `bsommers/synth@3e4e66f`.
  - [x] **Phase 11 (`LLM-01..03`, `LLM-06`, `MODEL-06`)**: Opt-in LLM substrate. `flowscope llm verdict` and `flowscope llm mine` are the only scan-adjacent entry points; `flowscope scan` does not call a provider. Verdicts are cached. Ollama is the default local provider. Mined YAML stays unloaded until the unreviewed marker is removed. See [`docs/LLM.md`](LLM.md).
  - [x] **Phase 12 (`LLM-04..05`)**: LLM Semantic Detectors & FP Triage. Added `flowscope llm detect` (auth-family CWEs 862/863/306/287/269/352/276 via `context.rs` slices) and annotate-only `flowscope llm triage`. Measured with local Ollama (`qwen2.5-coder:7b`): `9/14` (`0.6429`) Python gold auth detection rate (`precision 0.2571`, `TN 4/11`); real-CVE (`n=6` feasibility set) precision `0.1667 -> 0.1818` (`+0.0151`), recall `0.3333` (`0.0000` loss), MCC `-0.5000 -> -0.4848`.

- [x] **Issue #14**: Matthews Correlation Coefficient (MCC) in Evaluation Metrics Schema.
- [x] **Issue #16**: Self-Contained Tracked Benchmark Corpus Fixtures & Clean-Clone Contract Resolution.
- [x] **Issue #15**: Power Analysis and Statistical Stability Subcommands (`flowscope-eval power`, `flowscope-eval stability`).
- [x] **Issue #13**: CI Corpus Syntax Validation Gate across Polyglot Fixtures (`scripts/audit_compilation.sh` in `.github/workflows/bench.yml`).
- [x] **Issue #12**: Expand Held-Out Benchmark Slices for Low-Sample Strata ($n \ge 39$): Expanded `eval/data/sample_diversevul.jsonl` and `eval/data/sample_primevul.jsonl` to 720 samples each (40 vuln, 40 safe per covered CWE across 9 CWEs), achieving Wilson half-width $\le \pm 0.044 \le \pm 0.15$ per CWE stratum (every stratum observed at 40/40, i.e. 100% recall and 0 false positives; the bound widens as recall drops, up to ±0.148 at 20/40) with 0 underpowered strata.
  > **Correction (2026-11-19):** The sample PrimeVul/DiverseVul files (`eval/data/sample_primevul.jsonl`, `eval/data/sample_diversevul.jsonl`) are template-generated **synthetic smoke data**, not real held-out CVE data. The 100% precision/recall observed on them reflects synthetic-smoke plumbing and has no real-world evidential weight; real-CVE ground truth is planned in Phase 7 of milestone `v0.5.0`. See [`eval/data/README.md`](../eval/data/README.md).
- [x] **Branding & Assets**: High-tech cybernetic vector logo, icons (multi-res 16px–512px, favicon.ico), OpenGraph hero banner, and GitHub "About" metadata synchronization (`docs/GITHUB_ABOUT.md`) across `bsommers/flowscope` and `nonontic/flowscope`.
- [x] **End-to-End MCC Integration**: Added True Negatives (`TN`) and Matthews Correlation Coefficient (`MCC`) across `src/report/compare.rs`, `eval/power.py`, `scripts/run_benchmark.sh`, `docs/BENCHMARK_REPORT.md`, and `README.md`.
- [x] **Synth Corpus Statistical Power Expansion Plan (`docs/SYNTH_CORPUS_EXPANSION_PLAN.md`)**: 5-dimensional structural diversity roadmap to raise all `synth` language negative controls, framework mirrors, and per-CWE strata to $n \ge 39$ without duplicating weakness patterns.

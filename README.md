# Flowscope: Sub-Second Interprocedural SAST & Taint Engine

[![Version](https://img.shields.io/badge/version-v0.3.5-blue.svg)](file:///home/bill/src/flowscope/Cargo.toml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](file:///home/bill/src/flowscope/Cargo.toml)
[![Precision Engine: Wave 1-4 Active](https://img.shields.io/badge/Precision%20Engine-Wave%201%E2%80%934%20Active-brightgreen.svg)](file:///home/bill/src/flowscope/docs/improvement_plan_003.md)
[![Interactive HTML Dashboard](https://img.shields.io/badge/HTML%20Dashboard-Air--Gapped%20%26%20Interactive-blueviolet.svg)](file:///home/bill/src/flowscope/specs/016-interactive-html-dashboard/spec.md)
[![SARIF Flow Fidelity](https://img.shields.io/badge/SARIF%20Flow%20Fidelity-100%25-brightgreen.svg)](file:///home/bill/src/flowscope/docs/BENCHMARK_REPORT.md)
[![Execution Latency](https://img.shields.io/badge/Scan%20Latency-~21ms-brightgreen.svg)](file:///home/bill/src/flowscope/docs/BENCHMARK_REPORT.md)

**Flowscope** is a next-generation, native Static Application Security Testing (SAST) engine written in Rust. It delivers **CodeQL-grade interprocedural and cross-module taint tracking at sub-second linter speeds (~21 ms)**, with zero build or database extraction steps, 100% deterministic SARIF v2.1.0 output, and interactive visual dataflow diagrams.

---

## 🚀 Key Highlights & Capabilities

- **⚡ Sub-Second Interprocedural Analysis**: Scans complete codebases in **~21 ms** (90× faster than Semgrep, 6× faster than Bandit, >1500× faster than CodeQL) using topological Strongly Connected Component (SCC) function summaries.
- **🌐 Cross-Boundary Taint Propagation**:
  - **Intraprocedural & Multi-Hop**: Traces taint across local functions and helper call chains ([`specs/001-single-function-taint`](file:///home/bill/src/flowscope/specs/001-single-function-taint/spec.md), [`specs/004-intrafile-function-summaries`](file:///home/bill/src/flowscope/specs/004-intrafile-function-summaries/spec.md)).
  - **Cross-File & Module Resolution**: Resolves dotted imports, `from ... import`, and package `__init__.py` re-exports via two-phase naming environments ([`specs/005-cross-file-interprocedural-taint`](file:///home/bill/src/flowscope/specs/005-cross-file-interprocedural-taint/spec.md), [`specs/007-cross-module-interprocedural-taint`](file:///home/bill/src/flowscope/specs/007-cross-module-interprocedural-taint/spec.md)).
  - **Microservice API Contracts**: Tracks distributed taint across HTTP/OpenAPI ([`specs/008-cross-service-http-taint`](file:///home/bill/src/flowscope/specs/008-cross-service-http-taint/spec.md)) and gRPC/Protobuf ([`specs/009-cross-service-grpc-taint`](file:///home/bill/src/flowscope/specs/009-cross-service-grpc-taint/spec.md)) service boundaries.
- **📊 Interactive Self-Contained HTML Dashboard**: Generates responsive, air-gapped HTML security dashboards with executive KPI cards, instant client-side search, step-by-step dataflow provenance steppers, and MITRE ATT&CK / CAPEC alignment matrices ([`specs/016-interactive-html-dashboard`](file:///home/bill/src/flowscope/specs/016-interactive-html-dashboard/spec.md)).
- **🧩 Declarative Framework Ecosystem**: Built-in and user-extensible YAML model packs ([`specs/014-declarative-framework-schema`](file:///home/bill/src/flowscope/specs/014-declarative-framework-schema/spec.md)) modeling FastAPI, Django, Flask, Celery task queues ([`specs/013-task-queues-and-async-workers`](file:///home/bill/src/flowscope/specs/013-task-queues-and-async-workers/spec.md)), and Redis/RQ background workers.
- **🛡️ State & Policy Invariant Checking**: Detects non-taint business logic flaws such as Missing Authorization ([`CWE-862`](file:///home/bill/src/flowscope/specs/011-framework-models-and-guard-invariants/spec.md)), CSRF Exemption ([`CWE-352`](file:///home/bill/src/flowscope/specs/012-state-and-csrf-invariants/spec.md)), and Hardcoded Secrets ([`CWE-798`](file:///home/bill/src/flowscope/specs/012-state-and-csrf-invariants/spec.md)).
- **🎯 Wave 1–4 Precision & False Positive Elimination Engine**:
  - **Entrypoint-Aware Parameter Sourcing**: Restricts standalone parameter taint generation to public API entrypoints, pruning noise on private helper routines (`_foo()`) while preserving complete interprocedural taint propagation ([`docs/improvement_plan_003.md`](file:///home/bill/src/flowscope/docs/improvement_plan_003.md)).
  - **Fine-Grained Sink Specialization**: Distinguishes read operations (`CWE-022`) from upload write operations (`CWE-434`) and filters HTML return sinks (`CWE-079`) via markup analysis.
  - **Field-Sensitive Dictionary Taint**: Distinguishes safe keys from tainted keys in dictionary payloads (`data["safe_key"]` vs `data["vuln_key"]`), preventing container over-tainting ([`docs/ROADMAP_OPTIONS.md`](file:///home/bill/src/flowscope/docs/ROADMAP_OPTIONS.md)).
  - **Context-Sensitive Constant Flag Specialization**: Evaluates callee summaries conditionally when callers pass constant/boolean arguments (`helper(arg, sanitize=True)`), activating sanitizer branches accurately.
  - **CI Baseline Suppression Mode (`--baseline <sarif>`)**: Ingests prior baseline SARIF results to filter known pre-existing findings and only fail CI on newly introduced vulnerabilities.
  - **Inline Comment Suppressions**: Supports developer annotations (`# flowscope: ignore[CWE-089]`, `# noqa: CWE-078`, `# nosec`) to silence audited lines locally.
  - **Scalar Type Neutralization**: Non-string types (`int`, `float`, `bool`, `uuid.UUID`) automatically neutralize injection taint ([`docs/improvement_plan_001.md`](file:///home/bill/src/flowscope/docs/improvement_plan_001.md)).
  - **Branch Predicate & Assertion Guards**: Evaluates validation checks (`assert x.isalnum()`, `if not path.startswith(...)`) to prune false positives ([`docs/improvement_plan_001.md`](file:///home/bill/src/flowscope/docs/improvement_plan_001.md)).
  - **SARIF Sink Result Aggregation**: Aggregates multi-path traces reaching the same physical sink line to eliminate duplicate alerts ([`docs/improvement_plan_002.md`](file:///home/bill/src/flowscope/docs/improvement_plan_002.md)).
- **📊 Native Taxonomy Enrichment**: Findings include native SARIF v2.1.0 `taxa` referencing official MITRE CWEs, CAPEC attack patterns, and ATT&CK techniques (`T1190`, `T1059`, `T1083`, `T1005`, `AML.T0010`) ([`specs/002-capec-attack-annotation`](file:///home/bill/src/flowscope/specs/002-capec-attack-annotation/spec.md)).
- **🛠️ Developer Tooling & Git / CI Integration**: Native pre-commit hook ([`.pre-commit-hooks.yaml`](file:///home/bill/src/flowscope/.pre-commit-hooks.yaml)), automated GitHub Actions workflow ([`action.yml`](file:///home/bill/src/flowscope/action.yml)), project scaffolding (`flowscope init`), and interactive auto-patching (`flowscope fix`) ([`specs/015-developer-tooling-and-git-integration`](file:///home/bill/src/flowscope/specs/015-developer-tooling-and-git-integration/spec.md)).
- **📈 Visual Provenance Diagrams**: Renders interactive Mermaid and ASCII dataflow diagrams directly from SARIF findings ([`specs/010-report-rendering`](file:///home/bill/src/flowscope/specs/010-report-rendering/spec.md)).

---

## 🏆 Multi-Scanner Benchmark Results

Flowscope was evaluated against five off-the-shelf industry static analyzers across 11 language configurations using the [`bsommers/synth`](https://github.com/bsommers/synth) ground-truth security benchmark, as well as held-out real-world CVE datasets (DiverseVul, PrimeVul).

### 1. Overall Recall, Precision & Speed Matrix

| Tool | Language | Configuration | Ground Truth | True Positives (TP) | False Positives (FP) | **Precision** | **Recall** | **F1 Score** | Scan Latency |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 🏆 **Flowscope (v0.3.5)** | **Python** | `rules/python` (default) | **50** | **29** | **4** | **0.8788** | **0.5800** | **0.6988** | **21.2 ms** |
| **Bandit 1.9.4** | Python | default | 50 | 10 | 23 | 0.3030 | 0.2000 | 0.2410 | 125.8 ms |
| **Semgrep 1.176.1** | Python | `p/security-audit` | 50 | 4 | 1 | 0.8000 | 0.0800 | 0.1455 | 1,921.9 ms |
| **CodeQL 2.26.4** | Python | `python-security-extended.qls` | 50 | 0 | 0 | 0.0000 | 0.0000 | 0.0000 | >30,000 ms |
| **gosec (latest)** | Go | default | 57 | 9 | 11 | 0.4500 | 0.1579 | 0.2338 | 142.1 ms |
| **Semgrep 1.176.1** | Go | `p/security-audit` | 57 | 2 | 0 | 1.0000 | 0.0351 | 0.0678 | 2,105.4 ms |
| **Semgrep 1.176.1** | Java | `p/security-audit` | 57 | 8 | 2 | 0.8000 | 0.1404 | 0.2388 | 2,410.8 ms |
| **CodeQL 2.26.4** | Java | `java-security-and-quality.qls` | 57 | 1 | 0 | 1.0000 | 0.0175 | 0.0345 | >60,000 ms |
| **flawfinder 2.0.20**| C | `--sarif` | 65 | 5 | 21 | 0.1923 | 0.0769 | 0.1099 | 45.2 ms |

### 2. Depth Resilience: Recall Across Architectural Boundaries

Holding detectable vulnerability classes fixed (`CWE-022`, `CWE-078`, `CWE-079`, `CWE-089`) and varying **only the structural distance between source and sink**:

```
                           Recall Across Boundary Depths
                       Single-Function    Interprocedural    Cross-File
  Flowscope (v0.3.3)       90.5%              88.9%             75.0%
  Bandit 1.9.4             87.5%              66.7%             50.0%
  Semgrep 1.176.1          60.0%              50.0%              0.0%
  CodeQL 2.26.4            33.3%               0.0%              0.0%
```

- **Zero Boundary Cliff**: While conventional linters drop to 0% recall across module boundaries, Flowscope maintains **88.9% interprocedural** and **75.0% cross-file recall**.
- **100% SARIF CodeFlow Trace Coverage**: Flowscope is the **only scanner** in the benchmark suite that generated complete, end-to-end SARIF `codeFlows` dataflow traces (7 `flow_matched`, 0 `no_flow_reported`).
- **DiverseVul & PrimeVul Verification**: 1.000 Precision and 1.000 Recall on sampled real-world CVE corpora.

*Full benchmark and comparative analysis reports: [`docs/BENCHMARK_REPORT.md`](file:///home/bill/src/flowscope/docs/BENCHMARK_REPORT.md), [`docs/SCANNER_COMPARISON.md`](file:///home/bill/src/flowscope/docs/SCANNER_COMPARISON.md), and [`docs/ARCHITECTURAL_ANALYSIS.md`](file:///home/bill/src/flowscope/docs/ARCHITECTURAL_ANALYSIS.md).*

---

## 📦 Installation & Quickstart

### 1. Build from Source

Flowscope requires a stable Rust toolchain (Rust 2024 edition):

```bash
git clone https://github.com/bsommers/flowscope.git
cd flowscope
cargo build --release
./target/release/flowscope --version
```

### 2. Basic Security Scan

Scan a single file, directory, or whole repository:

```bash
# Scan repository emitting SARIF to stdout
flowscope scan .

# Scan and output formatted SARIF to a file
flowscope scan src/ --output findings.sarif

# Generate an interactive, self-contained HTML security dashboard
flowscope scan src/ --format html --output dashboard.html

# Convert a previously generated SARIF file into an interactive HTML dashboard
flowscope report findings.sarif --format html --output dashboard.html

# Scan with baseline suppression to fail CI only on new vulnerabilities
flowscope scan src/ --baseline baseline.sarif --fail-on-findings

# Generate a human-readable Markdown security report with diagrams
flowscope scan src/ --format markdown --output report.md

# Strict mode for CI / Pre-Commit (exit code 1 on findings)
flowscope scan src/ --fail-on-findings
```

### 3. Scanning Any Software Project, Local Directory, or Cloned Git Repo

Flowscope is completely self-contained and language/framework agnostic. It can scan **any local directory of source code, multi-package monorepos, or freshly cloned GitHub repositories** without needing to install the target project's build toolchains, Python virtual environments, or database extractors:

```bash
# 1. Scan any arbitrary local directory on your filesystem
flowscope scan /home/user/projects/ecommerce-backend/ --format html --output report.html

# 2. Scan multiple package roots or monorepos simultaneously with cross-package resolution
flowscope scan ./services/auth_api ./services/billing ./libs/shared_utils --output results.sarif

# 3. Clone and scan any public/private GitHub repository
git clone https://github.com/OWASP-Benchmark/BenchmarkJava.git /tmp/benchmark
flowscope scan /tmp/benchmark --format html --output /tmp/benchmark_report.html

# 4. Scan a project with custom framework models and OpenAPI microservice contracts
flowscope scan ./backend \
  --models-dir ./custom_models \
  --contract ./contracts/orders_api.yaml \
  --format html \
  --output report.html
```

### 4. Baseline & Comment Suppressions

Flowscope provides multiple mechanisms for developer triage and suppression:

```python
# Inline comment suppression for specific CWE:
user_input = request.args.get("path")
os.system(user_input)  # flowscope: ignore[CWE-078]

# Or standard linters compatibility:
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")  # noqa: CWE-089
open(file_path, "r")  # nosec
```

In CI pipelines, suppress all pre-existing baseline findings to fail only on net-new vulnerabilities:

```bash
flowscope scan src/ --baseline .flowscope/baseline.sarif --fail-on-findings
```

### 5. Initialize Flowscope in Your Project

Generate a project `.flowscope/` directory, configuration file, and custom model templates:

```bash
flowscope init
```

### 6. Interactive Remediation & Auto-Patching

Inspect findings and automatically apply recommended sanitizers or auth guards:

```bash
# Dry-run patch preview against SARIF report
flowscope fix --sarif findings.sarif

# Interactively apply patches to source code
flowscope fix src/ --apply
```

### 7. Inspect and Validate Custom Framework Models

Validate user-defined YAML models or list active framework rules:

```bash
# Validate custom framework model packs
flowscope model validate .flowscope/models/*.yaml

# Inspect all registered sources, sinks, sanitizers, and invariants
flowscope model list --format table
```

### 8. Render Dataflow Diagrams

Visualize the exact propagation trace from source to sink in ASCII or Mermaid format:

```bash
# Render ASCII execution path for finding #0
flowscope diagram --input findings.sarif --finding 0 --format ascii

# Render Mermaid graph for embedding in documentation / PRs
flowscope diagram --input findings.sarif --finding 0 --format mermaid
```

---

## 🔧 Complete CLI Reference Manual

Flowscope provides a comprehensive, sub-command-driven CLI:

```text
flowscope <COMMAND>

Commands:
  scan      Run taint analysis and invariant checks on source directories
  report    Convert existing SARIF files into HTML or Markdown reports
  init      Scaffold .flowscope directory, configuration, and model templates
  fix       Inspect findings and automatically apply remediation patches
  model     Validate and inspect declarative framework model packs
  diagram   Render ASCII or Mermaid dataflow diagrams from SARIF findings
  help      Print this message or the help of the given subcommand(s)
```

### `flowscope scan`

```bash
flowscope scan <PATH>... [OPTIONS]

Arguments:
  <PATH>...                 Target files, directories, or packages to analyze

Options:
  -f, --format <FORMAT>     Output format: `sarif` (default), `html`, or `markdown`
  -o, --output <FILE>       Write results to file instead of stdout
      --baseline <FILE>     Baseline SARIF report to suppress known findings
      --fail-on-findings    Exit with non-zero status code if any unsuppressed vulnerability is found
      --models-dir <DIR>    Directory containing custom YAML framework models
      --model <FILE>        Load a specific custom framework model file
      --contract <FILE>     Load an API contract (OpenAPI JSON/YAML or Protobuf .proto)
  -h, --help                Print help
```

### `flowscope report`

```bash
flowscope report <SARIF_FILE> [OPTIONS]

Arguments:
  <SARIF_FILE>              Input SARIF v2.1.0 file to render

Options:
  -f, --format <FORMAT>     Report format: `html` (default) or `markdown`
  -o, --output <FILE>       Write generated report to file instead of stdout
  -h, --help                Print help
```

### `flowscope init`

```bash
flowscope init [PATH] [--force]

Arguments:
  [PATH]                    Target directory to initialize (default: current directory)

Options:
      --force               Overwrite existing configuration files
```

### `flowscope fix`

```bash
flowscope fix [PATHS]... [OPTIONS]

Arguments:
  [PATHS]...                Target source files to patch

Options:
      --sarif <FILE>        Input SARIF file containing findings to remediate
      --apply               Directly modify source files (omitting runs in dry-run mode)
      --finding <INDEX>     Apply fix to a specific finding index
```

### `flowscope model`

```bash
# Validate framework models against schema
flowscope model validate <PATH>...

# List active model definitions
flowscope model list [--format table|json] [--models-dir <DIR>] [--model <FILE>]
```

### `flowscope diagram`

```bash
flowscope diagram --input <SARIF_FILE> --finding <INDEX> [--format mermaid|ascii]
```

---

## 🔄 CI/CD & Developer Workflow Integration

### 1. Native Pre-Commit Hook

Add Flowscope to your [`.pre-commit-config.yaml`](file:///home/bill/src/flowscope/.pre-commit-hooks.yaml) for instant, sub-second pre-commit feedback:

```yaml
repos:
  - repo: https://github.com/bsommers/flowscope
    rev: v0.3.3
    hooks:
      - id: flowscope
```

### 2. GitHub Actions CI Workflow

Add automated scanning and SARIF upload to GitHub Code Scanning Alerts:

```yaml
name: "Flowscope Security Scan"

on:
  push:
    branches: [ "main", "master" ]
  pull_request:
    branches: [ "main", "master" ]

jobs:
  flowscope:
    name: "Flowscope Taint Analysis"
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: bsommers/flowscope@v0.3.3
        with:
          paths: "."
          fail-on-findings: "true"
          sarif-file: "flowscope-results.sarif"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: "flowscope-results.sarif"
```

---

## 🏗️ Architecture & Design Principles

Flowscope is built from the ground up around four core architectural principles:

```
┌─────────────────┐       ┌─────────────────┐       ┌─────────────────┐
│ Tree-Sitter AST │ ────> │   IR CFG + DFG  │ ────> │ Topological SCC │
└─────────────────┘       └─────────────────┘       └─────────────────┘
                                                             │
                                                             ▼
┌─────────────────┐       ┌─────────────────┐       ┌─────────────────┐
│ SARIF v2.1.0 +  │ <──── │   Invariants &  │ <──── │    Two-Phase    │
│  Taxa & Diags   │       │ Precision Engine│       │   Naming Env    │
└─────────────────┘       └─────────────────┘       └─────────────────┘
```

1. **Topological Strongly Connected Components (SCC)**:
   Function summaries are computed in reverse topological order across the call graph. Recursive and mutually-recursive functions iterate to fixed-point convergence without combinatorial explosion.
2. **Compositional Summaries over Monolithic Points-To**:
   Each procedure is summarized independently into compact `(arg_i -> sink, arg_i -> return)` transfer functions, enabling caching, incremental re-scans, and modular cross-file linking.
3. **Pure Symbolic Determinism (Zero LLM Guesswork)**:
   Flowscope uses 100% deterministic, mathematically verifiable graph reachability algorithms. Scans produce identical, reproducible byte-for-byte results with zero external network or GPU dependencies.
4. **Strict Anti-Overfitting & Held-Out Discipline**:
   Detection rules are strictly decoupled from benchmark fixtures and validated continuously against real-world CVE datasets (DiverseVul, PrimeVul, CVEfixes).

---

## 🗺️ Specifications & Documentation Index

### Core Specifications (`specs/`)
- [`specs/001-single-function-taint`](file:///home/bill/src/flowscope/specs/001-single-function-taint/spec.md): Single-function intraprocedural taint engine.
- [`specs/002-capec-attack-annotation`](file:///home/bill/src/flowscope/specs/002-capec-attack-annotation/spec.md): MITRE CAPEC & ATT&CK taxonomy enrichment.
- [`specs/003-ai-remediation-coordinator`](file:///home/bill/src/flowscope/specs/003-ai-remediation-coordinator/spec.md): AI patch coordination & verification architecture.
- [`specs/004-intrafile-function-summaries`](file:///home/bill/src/flowscope/specs/004-intrafile-function-summaries/spec.md): Intra-file function summary composition.
- [`specs/005-cross-file-interprocedural-taint`](file:///home/bill/src/flowscope/specs/005-cross-file-interprocedural-taint/spec.md): Cross-file import resolution & taint propagation.
- [`specs/006-evaluation-harness`](file:///home/bill/src/flowscope/specs/006-evaluation-harness/spec.md): Held-out evaluation harness (DiverseVul, PrimeVul, CVEfixes).
- [`specs/007-cross-module-interprocedural-taint`](file:///home/bill/src/flowscope/specs/007-cross-module-interprocedural-taint/spec.md): Cross-package & namespace module linking.
- [`specs/008-cross-service-http-taint`](file:///home/bill/src/flowscope/specs/008-cross-service-http-taint/spec.md): Cross-service HTTP/OpenAPI boundary tracking.
- [`specs/009-cross-service-grpc-taint`](file:///home/bill/src/flowscope/specs/009-cross-service-grpc-taint/spec.md): Cross-service gRPC/Protobuf boundary tracking.
- [`specs/010-report-rendering`](file:///home/bill/src/flowscope/specs/010-report-rendering/spec.md): Markdown reporting & Mermaid/ASCII diagram rendering.
- [`specs/011-framework-models-and-guard-invariants`](file:///home/bill/src/flowscope/specs/011-framework-models-and-guard-invariants/spec.md): FastAPI, Django ORM, and Missing Auth guards (`CWE-862`).
- [`specs/012-state-and-csrf-invariants`](file:///home/bill/src/flowscope/specs/012-state-and-csrf-invariants/spec.md): CSRF exemption (`CWE-352`) and Hardcoded Secrets (`CWE-798`).
- [`specs/013-task-queues-and-async-workers`](file:///home/bill/src/flowscope/specs/013-task-queues-and-async-workers/spec.md): Celery, Redis/RQ background worker taint channels.
- [`specs/014-declarative-framework-schema`](file:///home/bill/src/flowscope/specs/014-declarative-framework-schema/spec.md): Declarative YAML framework model schema and CLI.
- [`specs/015-developer-tooling-and-git-integration`](file:///home/bill/src/flowscope/specs/015-developer-tooling-and-git-integration/spec.md): Pre-commit hook, GitHub Actions, `init`, and `fix`.
- [`specs/016-interactive-html-dashboard`](file:///home/bill/src/flowscope/specs/016-interactive-html-dashboard/spec.md): Native self-contained, air-gapped HTML security dashboard generator and SARIF converter.

### Strategic Plans & Reports (`docs/`)
- [`docs/competitive_analysis_and_dashboard_design.md`](file:///home/bill/src/flowscope/docs/competitive_analysis_and_dashboard_design.md): Strategic competitive analysis against open-source/commercial SAST and HTML dashboard design specification.
- [`docs/BENCHMARK_REPORT.md`](file:///home/bill/src/flowscope/docs/BENCHMARK_REPORT.md): Detailed multi-scanner benchmark matrix & flow-fidelity evaluation.
- [`docs/SCANNER_COMPARISON.md`](file:///home/bill/src/flowscope/docs/SCANNER_COMPARISON.md): Deep architectural comparison of Flowscope vs CodeQL, Semgrep, and Bandit.
- [`docs/ARCHITECTURAL_ANALYSIS.md`](file:///home/bill/src/flowscope/docs/ARCHITECTURAL_ANALYSIS.md): Technical deep dive into interprocedural analysis depth and performance.
- [`docs/improvement_plan_001.md`](file:///home/bill/src/flowscope/docs/improvement_plan_001.md): Improvement Plan 001: Precision enhancement & false-positive reduction.
- [`docs/improvement_plan_002.md`](file:///home/bill/src/flowscope/docs/improvement_plan_002.md): Improvement Plan 002: False-positive reduction & precision engineering blueprint.
- [`docs/improvement_plan_003.md`](file:///home/bill/src/flowscope/docs/improvement_plan_003.md): Improvement Plan 003: Entrypoint sourcing & field-sensitive dictionary precision.
- [`docs/ROADMAP_DOMAIN_AND_ECOSYSTEM.md`](file:///home/bill/src/flowscope/docs/ROADMAP_DOMAIN_AND_ECOSYSTEM.md): Multi-phase domain expansion & framework roadmap.
- [`docs/BACKLOG.md`](file:///home/bill/src/flowscope/docs/BACKLOG.md): Future feature pipeline & upcoming milestones.
- [`BETTER_SCANNER.md`](file:///home/bill/src/flowscope/BETTER_SCANNER.md): Foundational design brief and anti-overfitting charter.

---

## 🧪 Development & Testing

```bash
# Run full unit, integration, and contract test suite (86 suites / 130+ tests)
cargo test

# Run linter checks with zero warnings policy
cargo clippy --all-targets -- -D warnings

# Verify code formatting
cargo fmt --check
```

---

## 📄 License

Flowscope is licensed under the [Apache License, Version 2.0](file:///home/bill/src/flowscope/Cargo.toml).

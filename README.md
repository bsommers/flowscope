```text
  ▄████████  ▄█        ▄██████▄  ▄█     █▄    ▄████████  ▄████████  ▄██████▄     ▄███████▄    ▄████████ 
  ███    ███ ███       ███    ███ ███     ███  ███    ███ ███    ███ ███    ███   ███    ███   ███    ███ 
  ███    █▀  ███       ███    ███ ███     ███  ███    █▀  ███    █▀  ███    ███   ███    ███   ███    █▀  
 ▄███▄▄▄     ███       ███    ███ ███     ███  ███        ███        ███    ███   ███    ███  ▄███▄▄▄     
▀▀███▀▀▀     ███       ███    ███ ███     ███▀ ██████████ ███        ███    ███ ▀█████████▀  ▀▀███▀▀▀     
  ███        ███       ███    ███ ███     ███         ███ ███    █▄  ███    ███   ███          ███    █▄  
  ███        ███▌    ▄ ███    ███ ███ ▄█▄ ███   ▄█    ███ ███    ███ ███    ███   ███          ███    ███ 
  ███        █████▄▄██  ▀██████▀   ▀███▀███▀  ▄████████▀  ████████▀   ▀██████▀   ▄████▀        ████████▀  
             ▀                                                                                              
  ░▒▓█ TAINT ANALYZER // PURE RUST VECTOR ENGINE █▓▒░
```

<p align="center">
  <img src="assets/flowscope-banner.png" alt="Flowscope: Sub-Second Interprocedural SAST Engine in Pure Rust" width="850"/>
</p>

# Flowscope: Sub-Second Interprocedural SAST Engine

[![Version](https://img.shields.io/badge/version-v0.5.0-blue.svg)](Cargo.toml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Scan Latency](https://img.shields.io/badge/Scan%20Latency-~21ms-brightgreen.svg)](docs/BENCHMARK_REPORT.md)
<!-- bench:begin badge-precision -->[![Synth Precision (Python, JavaScript, TypeScript, Go)](https://img.shields.io/badge/Synth%20Precision-77.0%25-yellow.svg)](docs/BENCHMARK_REPORT.md)<!-- bench:end badge-precision -->
[![Flow Fidelity](https://img.shields.io/badge/SARIF%20Flow%20Fidelity%20(synth)-100%25-brightgreen.svg)](docs/BENCHMARK_REPORT.md)
[![Interactive HTML Dashboard](https://img.shields.io/badge/HTML%20Dashboard-Air--Gapped%20%26%20Interactive-blueviolet.svg)](specs/016-interactive-html-dashboard/spec.md)

**Flowscope** is a next-generation, native Static Application Security Testing (SAST) engine written in Rust. It delivers **CodeQL-grade interprocedural taint tracking at sub-second linter speeds (~21 ms)** — with zero build steps, zero language runtime requirements, compile-time embedded polyglot rule packs and MITRE taxonomies for standalone zero-config execution, cross-file class/DTO taint propagation across Python, JavaScript/TypeScript, and Go, 100% deterministic SARIF v2.1.0 output, and interactive self-contained HTML dashboards.

---

## ⚡ Why Flowscope?

```
                              THE SAST TRILEMMA
                              
                        Deep Interprocedural Taint
                             (Whole-Program)
                                  /\
                                 /  \
                                /    \
                      CodeQL   /      \   Flowscope (v0.4.0)
                              /   🎯   \  [Sub-second + Deep Taint + Zero Build]
                             /          \
                            /____________\
      Zero-Build & Fast Linter             High Precision & Low Noise
        (Bandit, Flawfinder)                   (Heavyweight SAST)
```

| Dimension | Heavyweight SAST (CodeQL) | Fast Linters (Bandit, Semgrep) | 🏆 Flowscope (v0.4.0) |
| :--- | :--- | :--- | :--- |
| **Scan Speed** | 30–60+ seconds (slow) | 0.1–2.0 seconds | **~21 milliseconds (ultra-fast)** |
| **Build Required?** | Yes (compiler/database extraction) | No | **No (Zero-build Tree-Sitter IR)** |
| **Interprocedural Recall** | Drops without entrypoint models | Drops to 0% across file imports | **88.9% interproc / 75.0% cross-file (v0.3.1 measurement, not regenerated)** |
| **Trace Provenance** | Complex / high overhead | None (point alerts only) | **100% SARIF `codeFlows` coverage** |
| **Precision & Noise** | High setup / tuning | Low precision (20–40% on AST) | **<!-- bench:begin precision-inline -->77.0%<!-- bench:end precision-inline --> synth precision (pooled)** |
| **HTML Dashboard** | Cloud-tethered or heavy reporting | Plain CLI text / JSON | **100% Air-gapped & self-contained** |

---

## 🏆 Benchmark Results at a Glance

Evaluated against the synthetic [`bsommers/synth`](https://github.com/bsommers/synth) security corpus:

<!-- bench:begin synth-table -->
| Language | TP | FP | FN | TN | Precision | Recall | F1 | MCC | 9-Taint-CWE Recall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Python** | 62 | 13 | 60 | 98 | 0.8267 | 0.5082 | 0.6294 | +0.4181 | 61/106 |
| **JavaScript** | 46 | 14 | 76 | 97 | 0.7667 | 0.3770 | 0.5055 | +0.2866 | 44/106 |
| **TypeScript** | 46 | 13 | 76 | 98 | 0.7797 | 0.3770 | 0.5083 | +0.2985 | 46/106 |
| **Go** | 27 | 14 | 102 | 97 | 0.6585 | 0.2093 | 0.3176 | +0.1102 | 26/106 |
| **Pooled** | 181 | 54 | 314 | 390 | **0.7702** | **0.3657** | **0.4959** | **+0.2813** | 177/424 |
<!-- bench:end synth-table -->

<!-- bench:begin synth-provenance -->
*Generated from `eval/results/bench-summary.json` — Flowscope `v0.5.0` on `bsommers/synth@3e4e66fc` (negative controls included; matching rule: `ruleId` + `uri` with ±3 line tolerance; wall-clock latency is deliberately not regenerated).*
<!-- bench:end synth-provenance -->

<!-- bench:begin synth-reading -->
Precision is the share of alerts that match a gold bug (181 of 235, 77.0%). Recall is the share of gold bugs found (181 of 495, 36.6%). F1 (0.50) blends those two and stays positive whenever both are positive. MCC is the correlation of alerts with labels once safe cases count: +1 is perfect agreement, 0 is chance, and a negative value means the alerts and the labels disagree. Pooled MCC is +0.28 (modest agreement).

Go is the row where F1 and MCC part company: F1 is 0.32, while MCC is +0.11 (weak agreement). Use recall for missed bugs, precision for review noise, and MCC when you need to know whether alerts track the labels.

True negatives are the safe-file count minus unmatched alerts, so an extra alert on a vulnerable file also lowers MCC.
<!-- bench:end synth-reading -->

### Third-Party Scanners (Carried Over from 2026-09 Comparative Pass, Not Re-Run)

| Tool | Target Language | True Positives (TP) | False Positives (FP) | **Precision** | **Recall** | **F1 Score** | **MCC** | Scan Latency |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Bearer CLI 2.1.1** | Python | 17 | 19 | 0.4722 | 0.3400 | 0.3953 | -0.3713 | 1,238.0 ms |
| **Bandit 1.9.4** | Python | 10 | 23 | 0.3030 | 0.2000 | 0.2410 | -0.6553 | 125.8 ms |
| **Semgrep 1.176.1** | Python | 4 | 1 | 0.8000 | 0.0800 | 0.1455 | +0.0795 | 1,921.9 ms |
| **CodeQL 2.26.4** | Python | 0 | 0 | 0.0000 | 0.0000 | 0.0000 | +0.0000 | >30,000 ms |

*See full multi-language benchmarks in [`docs/BENCHMARK_REPORT.md`](docs/BENCHMARK_REPORT.md) and architectural analysis in [`docs/SCANNER_COMPARISON.md`](docs/SCANNER_COMPARISON.md).*

---

## 🚀 Quickstart

### 1. Installation

```bash
# Linux & macOS (one-line installer — auto-detects x86_64 / arm64 and verifies SHA-256)
curl -sSL https://raw.githubusercontent.com/bsommers/flowscope/master/scripts/install.sh | sh
```

```powershell
# Windows PowerShell (x86_64 — verifies SHA-256 and adds to User PATH)
irm https://raw.githubusercontent.com/bsommers/flowscope/master/scripts/install.ps1 | iex
```

```bash
# Build from source (Rust toolchain)
git clone https://github.com/bsommers/flowscope.git
cd flowscope && cargo install --path . --force
```

### 2. Scan Any Local Project, Monorepo, or Remote Git URL

```bash
# Scan remote Git repository directly with zero local setup (Phase 18)
flowscope scan https://github.com/org/payment-service --format html --output dashboard.html

# Scan specific branch and subpath of a remote repository
flowscope scan https://github.com/org/monorepo --ref release/v2.1 --subpath services/auth

# Generate an interactive self-contained HTML security dashboard from local path
flowscope scan src/ --format html --output dashboard.html

# Emit SARIF v2.1.0 for CI/CD pipelines
flowscope scan src/ --output results.sarif

# Scan multi-package monorepo roots simultaneously
flowscope scan ./services/auth ./services/api ./libs/common --output results.sarif

# Strict CI mode: fail with exit code 1 on new vulnerabilities
flowscope scan src/ --baseline .flowscope/baseline.sarif --fail-on-findings

# Default scan seeds framework request objects. A library audit opts into every parameter:
flowscope scan ./pkg --source-mode all-params
```

### 3. Generate Visual Coverage Matrix, Benchmark Reports, or Offline Dashboards

```bash
# Generate interactive HTML vulnerability coverage heatmap (Phase 17)
flowscope coverage --format html --output coverage.html

# Generate multi-scanner comparative benchmark report with SVG charts (Phase 17)
flowscope compare --format html --output benchmark-compare.html

# Convert SARIF results to HTML offline
flowscope report results.sarif --format html --output dashboard.html
```

### 4. Real-Time IDE Security Linting (Cursor, VS Code, Zed, Neovim)

```bash
# Launch background Language Server Protocol (LSP) daemon over stdio
flowscope lsp
```
*Install the Cursor / VS Code extension from [`editors/cursor-vscode`](editors/cursor-vscode) for sub-15ms live keystroke taint analysis and one-click quickfixes.*

### 5. Automated GitHub PR Security Remediation Generator

```bash
# Generate remediation PR markdown files, patches, and create GitHub Pull Request
flowscope pr src/ --output-dir .flowscope/remediations/ --create-pr

# Emit standalone POSIX bash script (gh_pr.sh) for headless CI pipeline dispatch
flowscope pr src/ --output-dir .flowscope/remediations/ --script

# Perform dry-run PR synthesis filtered by CWE class
flowscope pr src/ --cwe CWE-089 --dry-run
```

---

## 🛡️ Core Capabilities

- **⚡ Sub-Second Strongly Connected Component (SCC) Engine**: Evaluates functions in reverse topological call-graph order with memoized summary transfer functions.
- **🔌 Language Server Protocol (LSP 3.17) Daemon**: Real-time in-memory buffer analysis (< 15ms latency) and quickfix suppressions for Cursor, VS Code, Neovim, Zed, and Helix.
- **🌐 Cross-Boundary Taint Propagation**: Resolves multi-hop helper functions, cross-file imports, and distributed microservice boundaries across OpenAPI and gRPC contracts.
- **📦 Direct Remote Git URL Ingestion**: Shallow-clones remote repos (`https://...`, `ssh://...`, `git://...`) into ephemeral sandboxes with automatic RAII teardown and standard SARIF `versionControlProvenance`.
- **📊 Interactive Self-Contained HTML Dashboard**: Zero external CDN dependencies, dark-mode UI, executive KPI cards, instant client-side search, and step-by-step dataflow provenance timelines.
- **🗺️ Language vs. CWE Coverage Heatmap**: Visual matrix tracking detection density across languages, CWEs, CAPEC attack patterns, and MITRE ATT&CK techniques.
- **🎯 Wave 1–4 Precision Engine**: Field-sensitive dictionary taint, scalar type neutralization, branch guard pruning, entrypoint-aware sourcing, and comment suppressions (`# flowscope: ignore`).
- **🧩 Declarative Framework Models**: Built-in and user-extensible YAML models for FastAPI, Django, Flask, Celery, and Redis/RQ task queues.
- **🛠️ Automated Fixes & CI Integrations**: Pre-commit hooks, GitHub Actions workflows, project scaffolding (`flowscope init`), and auto-remediation (`flowscope fix`).
- **🤖 Automated GitHub PR Remediation Generator (`flowscope pr`)**: Synthesizes production-ready pull requests and patches with multi-step taint provenance, authoritative taxonomy citations (CWE, CAPEC, ATT&CK, ATLAS, OWASP), unit test templates, and headless Git dispatch.
- **🔒 Opt-in LLM layer (`flowscope llm`)**: Off unless you run it. `flowscope scan` stays air-gapped. Verdicts are cached by finding, code context, model, and prompt version. The default provider is local Ollama. `llm detect` reports authorization-family findings from code slices, and `llm triage` annotates SARIF without deleting findings. Mined library specs are reviewable YAML that the rule loader ignores until the unreviewed marker is removed. See [`docs/LLM.md`](docs/LLM.md).

---

## 📦 Installation

### One-Line Universal Install (Linux & macOS)
```bash
curl -sSL https://raw.githubusercontent.com/bsommers/flowscope/master/scripts/install.sh | sh
```

### Standalone Pre-Built Binaries (GitHub Releases)
Download pre-compiled release bundles with standalone binaries, rules, and checksums from [GitHub Releases](https://github.com/bsommers/flowscope/releases). See [`docs/DISTRIBUTION.md`](docs/DISTRIBUTION.md) for multi-platform packaging details.

### Homebrew (macOS & Linux)
```bash
brew install nonontic/tap/flowscope
```

### Cargo (Crates.io or Git)
```bash
cargo install --git https://github.com/bsommers/flowscope.git
```

---

## 📚 Documentation & Sitemap

| Document | Description |
| :--- | :--- |
| 📖 **[`docs/CLI_REFERENCE.md`](docs/CLI_REFERENCE.md)** | **Complete CLI Reference Manual** — All subcommands (`scan`, `report`, `pr`, `coverage`, `init`, `fix`, `lsp`, `model`, `diagram`, `compare`, `llm`), arguments, and flags, plus the `flowscope-eval` harness. |
| 🔒 **[`docs/LLM.md`](docs/LLM.md)** | **Opt-in LLM layer** — Local Ollama by default, hosted providers only when selected, verdict cache, review-before-load spec mining, semantic auth detection (`detect`), and annotate-only FP triage (`triage`). |
| 🔄 **[`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md)** | **CI/CD & Developer Workflows** — Pre-commit hooks, GitHub Actions, baseline CI gating, and comment suppressions. |
| 📦 **[`docs/DISTRIBUTION.md`](docs/DISTRIBUTION.md)** | **Binary Distribution & Packaging Guide** — Multi-platform release packaging for Linux, macOS (Apple Silicon / Intel), and Windows. |
| 📊 **[`docs/BENCHMARK_REPORT.md`](docs/BENCHMARK_REPORT.md)** | **Benchmark Matrix** — Detailed performance & accuracy scores vs CodeQL, Semgrep, Bearer, Bandit, gosec, flawfinder. |
| 🔬 **[`docs/SCANNER_COMPARISON.md`](docs/SCANNER_COMPARISON.md)** | **Competitive & Architectural Comparison** — Deep dive into taint analysis depth and trade-offs. |
| 📑 **[`docs/competitive_analysis_and_dashboard_design.md`](docs/competitive_analysis_and_dashboard_design.md)** | **Strategic Market Positioning & Dashboard Spec** — Commercial SAST analysis and UI architecture. |
| 🚀 **[`docs/RELEASE_NOTES.md`](docs/RELEASE_NOTES.md)** | **Release Notes** — Highlights and summary of v0.5.0 frontend taint fidelity, real-CVE ground truth, opt-in LLM triage, and prior v0.4.x releases. |
| 🔌 **[`docs/LSP_HOWTO.md`](docs/LSP_HOWTO.md)** | **LSP Daemon & Editor How-To** — Setup guides for Cursor, VS Code, Neovim, Zed, and Helix. |
| 🗺️ **[`docs/BACKLOG.md`](docs/BACKLOG.md)** | **Project Roadmap & Pipeline** — Completed milestones and upcoming feature roadmap. |
| 📋 **[`docs/CHANGELOG.md`](docs/CHANGELOG.md)** | **Release Changelog** — Comprehensive version history and shipped capabilities. |
| 🏷️ **[`docs/GITHUB_ABOUT.md`](docs/GITHUB_ABOUT.md)** | **GitHub Settings & Branding** — About section description, topics, URLs, and vector asset guidelines. |
| 📈 **[`eval/README.md`](eval/README.md)** | **Evaluation Harness** — External dataset benchmarking (`run`; bundled samples are synthetic smoke data), statistical power matrix (`power`), measurement stability (`stability`), and Phase 5 CI gates (`probes`, `bench-summary`, `bench-render`, `check-claims`). |
| 🧬 **[`docs/SYNTH_CORPUS_EXPANSION_PLAN.md`](docs/SYNTH_CORPUS_EXPANSION_PLAN.md)** | **Synth Corpus Statistical Expansion Plan** — 5-dimensional structural diversity matrix and roadmap to bring all languages and CWE strata to $n \ge 39$. |
| 🧪 **[`docs/TEST_COVERAGE.md`](docs/TEST_COVERAGE.md)** | **Test Coverage Report** — Measured line/function coverage and prioritized test gaps. |
| 🛡️ **[`audit/`](audit/)** | **Audit & Peer-Review Reports** — OmniReview academic assessments, benchmark power audits, and telemetry. |
| 🔒 **[`SECURITY.md`](SECURITY.md)** | **Security policy** — How to report a vulnerability, and what must stay out of the public tree. |
| 📐 **[`specs/`](specs)** | **Engineering Specifications** — Formal specifications for all architecture phases. |

---

## 🧪 Development & Testing

```bash
# Run full unit, integration, and contract test suite (87 suites / 140+ tests)
cargo test

# Run linter checks with zero warnings policy
cargo clippy --all-targets -- -D warnings

# Verify code formatting
cargo fmt --check
```

---

## 📖 Citation

If you use Flowscope in your academic research or benchmarking evaluations, please cite our research artifact:

```bibtex
@software{flowscope2026,
  author = {Sommers, Bill},
  title = {Flowscope: Sub-Second Polyglot Static Taint Analysis with SARIF Flow Fidelity},
  year = {2026},
  url = {https://github.com/bsommers/flowscope},
  version = {0.4.0}
}
```

See [`CITATION.cff`](CITATION.cff) for complete metadata.

---

## 📄 License

Flowscope is licensed under the [Apache License, Version 2.0](LICENSE).


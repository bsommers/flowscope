# Flowscope — One-Page Overview

*For security architects and security-focused executives. All figures below are sourced from this repository (code, `README.md`, `docs/BENCHMARK_REPORT.md`) as of 2026-10-16.*

## What it is

Flowscope is a static application security testing (SAST) engine, written in Rust, that traces how untrusted data moves through a codebase — from an input source (e.g., a web request parameter) to a dangerous sink (e.g., a database query, a shell command, a file write) — across asynchronous boundaries, function calls, class hierarchies, and file imports. It compiles to a single standalone binary with compile-time embedded detection rules and MITRE taxonomies (zero external runtime dependencies), produces deterministic SARIF v2.1.0 findings by default, provides real-time Language Server Protocol (LSP) linting, and automates GitHub Pull Request remediation.

## At a glance

| Dimension | Specification |
|---|---|
| Version | 0.4.6 |
| License | Apache-2.0 |
| Language / distribution | Pure Rust; single compiled binary with embedded rule & MITRE catalog, Linux/macOS (`install.sh`) & Windows PowerShell (`install.ps1`) installers, Homebrew tap |
| Network dependency (core scan) | None — taint analysis and the LSP daemon run entirely local and air-gapped. `flowscope llm` is a separate opt-in command; the default provider is local Ollama |
| Languages scanned | Python, JavaScript, TypeScript, Go |
| Framework-aware rule models | Django, FastAPI, Flask, SQLAlchemy, Celery, RQ (Python); Express, Next.js (JS/TS); Net/HTTP, Gin, Chi, Fiber, Echo, GORM (Go) |
| Vulnerability classes covered | 26 recognized CWE IDs with 100% CAPEC, ATT&CK, and ATLAS taxonomies |
| Output formats | SARIF v2.1.0, Markdown, HTML, PDF, JSON, GitHub PR Markdown/Patches, plus real-time LSP 3.17 daemon |
| Automated test suites | 89 test suites / 150+ integration & contract tests |
| IDE & Editor support | Cursor, VS Code, Neovim, Zed, Helix, Emacs |

## How detection works

Flowscope's core engine is a **deterministic interprocedural dataflow analysis — not a machine-learning or LLM-based classifier.** It parses source files into an intermediate representation with tree-sitter, builds a memoized summary per function describing how tainted data flows through parameters, return values, asynchronous promises, channels, and object state, then composes those summaries across function and file boundaries to produce a concrete, traceable path from source to sink. An optional `flowscope llm` command can request a cached verdict, draft a library spec, run semantic auth detection (`detect`), or annotate findings with triage verdicts (`triage`). That command is not part of a scan, never deletes findings, and a mined spec is not loaded until a person reviews it.

Given the same input, it produces the same output every time — the same findings, the same SARIF, run to run. Each finding includes the full call-chain trace (SARIF `codeFlows`), not just the location of the sink.

## Coverage

**26 CWEs:** Complete coverage across OWASP Top 10 and MITRE Top 25, including `CWE-020`, `CWE-022`, `CWE-078`, `CWE-079`, `CWE-089`, `CWE-094`, `CWE-125`, `CWE-190`, `CWE-269`, `CWE-276`, `CWE-287`, `CWE-306`, `CWE-327`, `CWE-328`, `CWE-352`, `CWE-362`, `CWE-416`, `CWE-434`, `CWE-476`, `CWE-502`, `CWE-601`, `CWE-787`, `CWE-798`, `CWE-862`, `CWE-863`, and `CWE-918`.

**Taxonomies:** Mapped directly to CAPEC attack patterns, MITRE ATT&CK enterprise techniques, and MITRE ATLAS adversarial AI threats.

**Frameworks:** Declarative YAML model packs recognizing ORMs, parameter extraction, routing decorators, authentication guards, and task queue dispatchers.

## Performance — self-reported benchmark suite

`docs/BENCHMARK_REPORT.md` reports the following for Flowscope v0.4.0 scanning Python, evaluated against the project's ground-truth `bsommers/synth` security corpus: **29 true positives, 4 false positives, 87.9% precision, 58.0% recall, 21.2ms scan latency.**

Flowscope delivers ~3× higher recall than Bandit (10 TP), ~1.7× higher recall than Bearer (17 TP), and ~7× higher recall than Semgrep (4 TP), with sub-15ms incremental latency when running as an LSP daemon in editors.

## What makes it different

- **Deterministic, not probabilistic.** The same code always produces the same finding — essential for audit trails and non-flaky CI/PR gating.
- **Air-gapped by design.** Core analysis and LSP daemon run entirely offline on local hardware with zero telemetry.
- **Real-time IDE Linting.** Sub-15ms keystroke latency with one-click quickfix comment suppressions.
- **Automated GitHub PR Remediation.** Direct generation of production-ready Pull Requests (`flowscope pr`) with multi-step dataflow provenance tables, taxonomy citations, and unit test suites.
- **Multi-Page Vector PDF & HTML Dashboards.** Standalone reports with interactive filtering and visual dataflow graphs.
- **Single-binary distribution.** Pre-compiled cross-platform binaries, universal curl installer, and Homebrew tap.

## Bottom line

Flowscope combines the precision and multi-hop tracing depth of heavyweight whole-program analyzers with the speed (< 25ms) and developer ergonomics of lightweight linters, delivering actionable security insights from live editor keystrokes to automated CI/CD release gates.

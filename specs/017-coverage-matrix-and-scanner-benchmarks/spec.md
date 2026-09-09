# Spec 017: Unified Coverage Matrix, Multi-Scanner Benchmark Suite & Visual Reporting

**Version**: 1.0.0  
**Status**: Approved  
**Author**: Flowscope Core Architecture Team  
**Date**: 2026-09-09  

---

## 1. Objectives & User Stories

### User Story 1: Language vs. CWE / Attack Vector Coverage Matrix (FR-017-01)
As a security architect or engineering manager, I want a visual coverage map showing Flowscope's detection capabilities across all supported languages, CWE vulnerability classes, and MITRE ATT&CK / CAPEC techniques so that I can immediately evaluate rule coverage, source/sink/sanitizer density, and analysis depth.

### User Story 2: Multi-Scanner Comparative Benchmark Dashboard (FR-017-02)
As a security evaluator or lead engineer, I want visual and tabular comparison reports benchmarking Flowscope against off-the-shelf commercial and open-source scanners (Bearer, Semgrep, CodeQL, Bandit, gosec, flawfinder) with scatter plots, boundary depth charts, and latency metrics so that I have clear empirical evidence of Flowscope's speed, precision, and depth resilience.

### User Story 3: Unified Interactive HTML Dashboard with Tab Navigation (FR-017-03)
As a developer or security analyst, I want a single, self-contained, air-gapped HTML dashboard that provides tabbed navigation between Findings Explorer, Coverage Matrix, and Benchmark Comparison, with clean print/PDF export styling.

### User Story 4: Dedicated CLI Commands (FR-017-04)
As a CI/CD engineer, I want standalone CLI commands (`flowscope coverage` and `flowscope compare`) with `--format html|markdown|json` options to generate targeted reports for compliance artifacts and automated PR comments.

---

## 2. Functional Requirements

- **FR-017-01 (Coverage Data Model)**: Compute full language × CWE matrix including rule counts (sources, sinks, sanitizers, invariants) and maximum propagation depth (intraprocedural, interprocedural, cross-file, cross-service).
- **FR-017-02 (Comparative Data Model)**: Provide verifiable benchmark datasets across 7 static analysis tools and 15 configurations, scoring TP, FP, FN, Precision, Recall, F1, Latency, and SARIF flow fidelity.
- **FR-017-03 (Visual Presentation)**: Render pure CSS/SVG visual charts:
  - Interactive Language × CWE Heatmap with color gradients and hover tooltips.
  - Scatter Plot (Precision vs Recall).
  - Boundary Cliff Resilience Chart (Single-Function → Interproc → Cross-File).
  - Execution Latency Comparison Chart.
- **FR-017-04 (Offline & Air-Gapped)**: 100% zero external dependencies (no external CDN links, no remote fonts, no npm packages).
- **FR-017-05 (Multi-Format Export)**: Support `html`, `markdown`, and `json` across all reporting subcommands.
- **FR-017-06 (Print / PDF Optimization)**: Provide `@media print` CSS styles formatted for clean PDF pagination and executive reporting.

---

## 3. Success Criteria & Verification

1. `flowscope coverage --format html --output coverage.html` generates a valid, self-contained HTML coverage heatmap.
2. `flowscope compare --format html --output compare.html` generates a valid, self-contained HTML benchmark comparison report with charts.
3. `flowscope scan . --format html --output dashboard.html` includes tabbed navigation for Findings, Coverage, and Benchmarks.
4. `flowscope coverage --format markdown` and `flowscope compare --format markdown` emit valid GitHub Flavored Markdown tables.
5. All existing test suites (86+ suites) and new integration tests pass with 0 errors and 0 clippy warnings.

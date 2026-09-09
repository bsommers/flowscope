# Implementation Plan: 017-coverage-matrix-and-scanner-benchmarks

**Goal**: Implement the Coverage Matrix and Multi-Scanner Benchmark Reporting Suite with dedicated CLI subcommands and unified HTML dashboard tabs.

---

## Architecture Plan

1. **`src/report/coverage.rs`**:
   - Data structures: `CoverageMatrix`, `LanguageCoverage`, `CweRuleEntry`, `TaxonomyMapping`.
   - Engine: Inspects loaded `RuleSet`, framework models (`rules/python/`, `rules/invariants/`, `.flowscope/models/`), and MITRE mappings.
   - Renderers: `render_coverage_html`, `render_coverage_markdown`, `render_coverage_json`.

2. **`src/report/compare.rs`**:
   - Data structures: `BenchmarkSuite`, `ScannerMetric`, `DepthResilience`, `LatencyComparison`.
   - Benchmark Dataset: Pre-compiled ground-truth scores across Flowscope, Bearer, Bandit, Semgrep, CodeQL, gosec, flawfinder.
   - Renderers: `render_compare_html` (with embedded SVG scatter plots and bar charts), `render_compare_markdown`, `render_compare_json`.

3. **`src/report/html.rs` & Styles**:
   - Add tab navigation headers (`[ 🛡️ Findings Explorer ]`, `[ 🗺️ Coverage Matrix ]`, `[ 🏆 Benchmark Comparison ]`).
   - Embed coverage heatmap and benchmark comparison views into the main scan dashboard.
   - Add print / PDF CSS media queries (`@media print`).

4. **CLI Integration (`src/cli/args.rs` & `src/cli/mod.rs`)**:
   - Add `Command::Coverage` and `Command::Compare` subcommands.
   - Wire handlers to output to stdout or `--output <FILE>`.

5. **Testing & Verification**:
   - Unit and integration tests in `tests/integration/us_coverage_and_comparison_reports.rs`.
   - Verify `cargo test`, `cargo clippy`, and `cargo fmt`.

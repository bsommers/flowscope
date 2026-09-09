# Tasks: specs/017-coverage-matrix-and-scanner-benchmarks

## Phase 1: Coverage Matrix Engine
- [x] T001: Implement data model and aggregation engine in `src/report/coverage.rs`
- [x] T002: Implement `render_coverage_html`, `render_coverage_markdown`, and `render_coverage_json`
- [x] T003: Add interactive CSS grid heatmap and rule density cards

## Phase 2: Multi-Scanner Benchmark Engine
- [x] T004: Implement benchmark data model and scores in `src/report/compare.rs`
- [x] T005: Implement embedded SVG scatter plot, depth resilience chart, and latency log bar chart
- [x] T006: Implement `render_compare_html`, `render_compare_markdown`, and `render_compare_json`

## Phase 3: Unified HTML Dashboard & Print / PDF Styling
- [x] T007: Update `src/report/html.rs` with tab navigation (`Findings`, `Coverage`, `Benchmarks`)
- [x] T008: Add `@media print` print/PDF styling rules to embedded CSS
- [x] T009: Export coverage and compare modules in `src/report/mod.rs`

## Phase 4: CLI Subcommands Wiring
- [x] T010: Update `src/cli/args.rs` with `Command::Coverage` and `Command::Compare`
- [x] T011: Implement `run_coverage` and `run_compare` in `src/cli/mod.rs`

## Phase 5: Verification & Documentation
- [x] T012: Author comprehensive integration tests in `tests/integration/us_coverage_matrix.rs` and `tests/integration/us_compare_reports.rs`
- [x] T013: Update `docs/CLI_REFERENCE.md`, `docs/BACKLOG.md`, and `README.md`
- [x] T014: Run full verification suite (`cargo test`, `cargo clippy`, `cargo fmt`)

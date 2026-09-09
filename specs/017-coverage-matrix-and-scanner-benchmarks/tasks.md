# Tasks: specs/017-coverage-matrix-and-scanner-benchmarks

## Phase 1: Coverage Matrix Engine
- [ ] T001: Implement data model and aggregation engine in `src/report/coverage.rs`
- [ ] T002: Implement `render_coverage_html`, `render_coverage_markdown`, and `render_coverage_json`
- [ ] T003: Add interactive CSS grid heatmap and rule density cards

## Phase 2: Multi-Scanner Benchmark Engine
- [ ] T004: Implement benchmark data model and scores in `src/report/compare.rs`
- [ ] T005: Implement embedded SVG scatter plot, depth resilience chart, and latency log bar chart
- [ ] T006: Implement `render_compare_html`, `render_compare_markdown`, and `render_compare_json`

## Phase 3: Unified HTML Dashboard & Print / PDF Styling
- [ ] T007: Update `src/report/html.rs` with tab navigation (`Findings`, `Coverage`, `Benchmarks`)
- [ ] T008: Add `@media print` print/PDF styling rules to embedded CSS
- [ ] T009: Export coverage and compare modules in `src/report/mod.rs`

## Phase 4: CLI Subcommands Wiring
- [ ] T010: Update `src/cli/args.rs` with `Command::Coverage` and `Command::Compare`
- [ ] T011: Implement `run_coverage` and `run_compare` in `src/cli/mod.rs`

## Phase 5: Verification & Documentation
- [ ] T012: Author comprehensive integration tests in `tests/integration/us_coverage_and_comparison_reports.rs`
- [ ] T013: Update `docs/CLI_REFERENCE.md`, `docs/BACKLOG.md`, and `README.md`
- [ ] T014: Run full verification suite (`cargo test`, `cargo clippy`, `cargo fmt`)

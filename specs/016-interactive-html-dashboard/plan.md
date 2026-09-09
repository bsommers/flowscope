# Implementation Plan: Phase 16 Interactive HTML Dashboard

**Spec**: [`specs/016-interactive-html-dashboard/spec.md`](file:///home/bill/src/flowscope/specs/016-interactive-html-dashboard/spec.md)  
**Parent Epic**: Reporting & Visual Provenance  

---

## 1. Work Breakdown Structure

### Task 1: HTML Report Renderer Implementation ([`src/report/html.rs`](file:///home/bill/src/flowscope/src/report/html.rs))
- [x] Create `src/report/html.rs` with `render_html(run: &ScanRun, rules: &RuleSet, roots: &[PathBuf]) -> String` and `render_html_from_sarif_json(sarif_json: &str) -> Result<String, String>`.
- [x] Embed modern, high-contrast dark/light responsive CSS design with cards, badges, timeline steppers, and metric tiles.
- [x] Embed client-side vanilla JavaScript for real-time search, severity filtering, CWE selection, and collapsible codeflow accordions.
- [x] Render MITRE ATT&CK and CAPEC taxonomy summary table with clickable badges.
- [x] Ensure 100% offline air-gapped compatibility (zero external CDN or network requests).

### Task 2: CLI Integration in `src/cli/mod.rs` & `src/report/mod.rs`
- [x] Update `src/report/mod.rs` to expose `pub mod html;` and `render_html`.
- [x] Update `src/cli/mod.rs` to accept `--format html` in `flowscope scan` and support `flowscope report <sarif> --format html`.
- [x] Verify help text and argument parsing.

### Task 3: Comprehensive Integration & Contract Tests
- [x] Add integration tests in `tests/integration/us_html_dashboard.rs`:
  - `test_html_dashboard_empty_findings_renders_clean_hero`
  - `test_html_dashboard_multi_findings_with_traces`
  - `test_html_dashboard_cli_scan_format_html`
  - `test_html_dashboard_cli_report_subcommand`
  - `test_html_dashboard_zero_external_network_dependencies`
- [x] Register test in `Cargo.toml`.
- [x] Verify `cargo test`, `cargo clippy --all-targets -- -D warnings`, and `cargo fmt`.

### Task 4: Documentation & Backlog Updates
- [x] Update `README.md` with HTML dashboard usage examples and screenshots/code snippets.
- [x] Update `docs/BACKLOG.md` marking Phase 16 as complete.
- [x] Increment tag to `v0.3.5`, commit, and push.

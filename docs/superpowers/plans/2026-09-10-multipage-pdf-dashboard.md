# Multi-Page PDF Security Report Generator (Spec 023) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add native, self-contained multi-page PDF security assessment report generation (`--format pdf`) to Flowscope without external headless browser or Node.js dependencies.

**Architecture:** Implement `src/report/pdf.rs` rendering standard PDF 1.4 vector documents with embedded Type 1 fonts (`Helvetica`, `Courier`), KPI summary cards, paginated finding containers with dataflow timelines, and coverage tables. Connect to `Format::Pdf` across `scan` and `report` subcommands.

**Tech Stack:** Rust (edition 2024), pure-Rust PDF 1.4 serializer.

## Global Constraints
- Pure Rust single-binary distribution with zero external runtime dependencies.
- Zero breaking changes to existing SARIF, Markdown, JSON, or HTML reporting formats.
- Strict compiler warning cleanliness (`cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`).

---

### Task 1: Pure-Rust PDF Document Builder Engine

**Files:**
- Create: `src/report/pdf.rs`
- Modify: `src/report/mod.rs`
- Test: `tests/integration/us_pdf_report_generation.rs`

**Interfaces:**
- Produces: `pub struct PdfDocument`, `pub fn render_pdf(run: &ScanRun, rules: &RuleSet, roots: &[PathBuf]) -> Vec<u8>`

- [ ] **Step 1: Write integration test for PDF binary structure in `tests/integration/us_pdf_report_generation.rs`**
  - Verify `%PDF-1.4` magic header, trailer, `/Root`, and `%%EOF`.
- [ ] **Step 2: Implement PDF 1.4 object writer, font resources, page tree, and stream compression/encoding in `src/report/pdf.rs`**
- [ ] **Step 3: Expose `render_pdf` in `src/report/mod.rs`**
- [ ] **Step 4: Run integration test and verify PDF generation**
  - `cargo test --test us_pdf_report_generation`
- [ ] **Step 5: Commit changes**
  - `git commit -m "feat(report): implement pure-Rust PDF document builder engine (Task 1)"`

---

### Task 2: Multi-Page Layout & Executive Report Sections

**Files:**
- Modify: `src/report/pdf.rs`
- Test: `tests/integration/us_pdf_report_generation.rs`

**Interfaces:**
- Produces: Complete 3-tier report (Executive KPI Summary, Paginated Findings with Dataflow, Language Coverage Matrix)

- [ ] **Step 1: Add test assertions in `tests/integration/us_pdf_report_generation.rs` for multi-page pagination with multiple findings**
- [ ] **Step 2: Implement Page 1 Executive Summary KPI cards, severity distribution, and project metadata banner**
- [ ] **Step 3: Implement Pages 2..K Findings Explorer with severity badges, location, CAPEC/ATT&CK taxa, and dataflow timelines with smart page-break detection**
- [ ] **Step 4: Implement Final Page Coverage Matrix table and running headers/footers with dynamic page numbers**
- [ ] **Step 5: Run tests and verify visual output and pagination**
  - `cargo test --test us_pdf_report_generation`
- [ ] **Step 6: Commit changes**
  - `git commit -m "feat(report): implement multi-page executive PDF report layout and pagination (Task 2)"`

---

### Task 3: CLI Subcommand Integration (`--format pdf`)

**Files:**
- Modify: `src/cli/args.rs`
- Modify: `src/cli/scan.rs`
- Modify: `src/cli/report.rs`
- Modify: `src/cli/mod.rs`
- Modify: `Cargo.toml`
- Test: `tests/integration/us_pdf_report_generation.rs`

**Interfaces:**
- Consumes: `Format::Pdf` in CLI arguments
- Produces: PDF output on `flowscope scan --format pdf` and `flowscope report --format pdf`

- [ ] **Step 1: Add integration tests for CLI `scan --format pdf -o out.pdf` and `report <sarif> --format pdf -o out.pdf`**
- [ ] **Step 2: Add `Format::Pdf` / `pdf` argument variant in `src/cli/args.rs`**
- [ ] **Step 3: Wire PDF format in `src/cli/scan.rs` and `src/cli/report.rs`**
- [ ] **Step 4: Run integration tests and ensure end-to-end execution passes**
  - `cargo test --test us_pdf_report_generation`
- [ ] **Step 5: Commit changes**
  - `git commit -m "feat(cli): wire --format pdf into scan and report subcommands (Task 3)"`

---

### Task 4: Quality Gates & Verification

**Files:**
- Modify: `docs/BACKLOG.md`
- Test: Entire test suite (`cargo test`)

- [ ] **Step 1: Run complete test suite `cargo test`**
- [ ] **Step 2: Run linter `cargo clippy --all-targets -- -D warnings`**
- [ ] **Step 3: Run formatter check `cargo fmt --check`**
- [ ] **Step 4: Update `docs/BACKLOG.md` marking PDF dashboard export complete**
- [ ] **Step 5: Commit final changes**
  - `git commit -m "docs(backlog): update backlog with completed multipage PDF report export (Task 4)"`

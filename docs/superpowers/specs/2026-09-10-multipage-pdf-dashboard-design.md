# Multi-Page PDF Security Report Generator Design Spec

**Date**: 2026-09-10  
**Status**: Approved  
**Milestone**: Spec 023 (Extends Phase 16/17 Dashboard)  

---

## 1. Overview & Purpose

Flowscope provides SARIF (`--format sarif`), terminal text, and interactive HTML dashboards (`--format html`). This specification introduces a native, self-contained **Multi-Page PDF Security Report Generator** (`--format pdf`) built in pure Rust.

The PDF report delivers an executive- and engineering-ready multi-page document without requiring external browser runtimes (such as headless Chrome, Puppeteer, or wkhtmltopdf), preserving Flowscope's zero-dependency single-binary architecture.

---

## 2. Architecture & Components

### 2.1 Pure-Rust PDF Document Engine (`src/report/pdf.rs`)
- PDF Format: Standard PDF 1.4 vector document format.
- Document Structure:
  - Header: `%PDF-1.4`
  - Body Objects: Info dictionary, Catalog, Pages tree, Page objects, Font resources, Content streams.
  - Cross-Reference Table (`xref`) and Trailer dictionary with byte offsets and `/Root` reference.
- Standard Type 1 Font Dictionaries:
  - `/F1` (`/Helvetica`) for body text, table cells, and descriptions.
  - `/F2` (`/Helvetica-Bold`) for titles, headers, and KPI metrics.
  - `/F3` (`/Helvetica-Oblique`) for secondary notes and metadata.
  - `/F4` (`/Courier`) for code snippets, file paths, and line numbers.

### 2.2 Layout Engine & Smart Pagination
- Page Dimensions: A4 portrait (595.28 pt $\times$ 841.89 pt).
- Margins: 40 pt left/right/top/bottom.
- Printable Area: 515.28 pt width $\times$ 761.89 pt height.
- Header & Footer:
  - Header: Target repository / path, scan timestamp, tool version.
  - Footer: "Flowscope Security Report", Confidentiality marker, dynamic page numbers ("Page X of Y").
- Smart Pagination Rules:
  - If a finding card or table row does not fit in the remaining page height ($Y < 80\text{ pt}$), a new page is automatically allocated.
  - Step items within a single finding trace are kept compact to minimize unnecessary page splits.

### 2.3 Report Sections
1. **Executive Summary & KPI Dashboard (Page 1)**:
   - Target project metadata box (Git URL, branch, revision, timestamp, tool version).
   - KPI Summary Cards (Total findings, Errors, Warnings, Notes, Unique CWEs, Multi-hop flows).
   - Severity Breakdown & Top Vulnerability Categories.
2. **Findings Detail Pages (Pages 2..K)**:
   - Categorized finding cards with severity badges (`[ERROR]`, `[WARNING]`, `[NOTE]`).
   - Vulnerability name & CWE ID (`CWE-089: SQL Injection`).
   - Physical location: file path, line number, enclosing function.
   - Taxa: CAPEC attack pattern and ATT&CK technique IDs.
   - Step-by-step Taint Provenance Trace (Source -> Propagators -> Sink).
3. **Coverage & Taxonomy Matrix (Final Page)**:
   - Language Support Table (Python, TypeScript, Go) with rule counts and analysis depths.
   - MITRE ATT&CK & CAPEC taxonomy coverage summary.

---

## 3. CLI Integration

- `flowscope scan <PATH|URL> --format pdf [-o <OUTPUT_PATH>]`
- `flowscope report <SARIF_FILE> --format pdf [-o <OUTPUT_PATH>]`
- If `-o` is omitted, binary PDF data is written to stdout.

---

## 4. Testing & Verification

1. `tests/integration/us_pdf_report_generation.rs`:
   - Validates PDF binary structure (`%PDF-1.4`, xref, trailer, %%EOF).
   - Validates multi-page pagination when scanning projects with multiple findings.
   - Validates CLI `--format pdf` for both `flowscope scan` and `flowscope report`.
2. Clean compiler gates: `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, `cargo test`.

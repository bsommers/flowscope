# Spec 016: Interactive Self-Contained HTML Security Dashboard

**Status**: Approved & In Implementation  
**Phase**: Phase 16  
**Parent Epic**: Reporting & Visual Provenance  

---

## 1. Executive Summary & Goal

Provide a native, zero-dependency, self-contained HTML dashboard report generator in Flowscope.
When invoked via `flowscope scan <path> --format html --output dashboard.html` or `flowscope report findings.sarif --format html --output dashboard.html`, Flowscope generates an interactive, modern, responsive single-file HTML document.

The dashboard allows developers, security engineers, and auditors to:
1. View high-level security posture KPIs (Total Findings, Severity Breakdown, Distinct CWEs, Multi-Hop Taint Counts, Latency).
2. Interactively search and filter findings by CWE ID, severity, file path, function, or MITRE ATT&CK technique.
3. Inspect step-by-step interactive `codeFlows` taint provenance traces (Source $\to$ Propagators $\to$ Sanitizers $\to$ Sink) with caller/callee context and line numbers.
4. View CWE distribution and MITRE ATT&CK / CAPEC taxonomy alignment matrices.
5. Work 100% offline in air-gapped CI/CD environments with zero external network or CDN dependencies.

---

## 2. Requirements & User Stories

### User Story 1: Command-Line Interface (`--format html`)
- **CLI Flag**: `flowscope scan <paths> --format html [--output <file.html>]`
- If `--output` is specified, writes the HTML document to that file. If omitted, outputs HTML to `stdout`.
- **Report CLI Subcommand**: `flowscope report <sarif_file> --format html [--output <file.html>]` converts any valid Flowscope SARIF v2.1.0 document into the HTML dashboard.

### User Story 2: Executive Summary Hero & Metric Cards
- Displays:
  - Header with Flowscope version, scan target path, timestamp (UTC ISO format), and scan runtime.
  - KPI Tiles:
    - **Total Findings Count** (styled by severity: green for 0, amber/red for >0).
    - **Severity Distribution**: Error / Warning / Note tallies.
    - **Vulnerability Diversity**: Count of distinct CWE classes detected.
    - **Trace Depth Complexity**: Tallies for single-function, interprocedural, cross-file, and cross-service traces.

### User Story 3: Interactive Filter, Search & Triage Controls
- Real-time client-side search input field filtering findings by:
  - Free-text query (matches rule ID, rule name, file path, function name, message text).
  - Severity dropdown / filter chips (`All`, `Error`, `Warning`, `Note`).
  - CWE dropdown selector (`All`, `CWE-022`, `CWE-078`, `CWE-089`, etc.).
- Active match counter: displays `Showing X of Y findings`.

### User Story 4: Findings Explorer with Step-by-Step Taint Stepper
- Each finding is rendered in an expandable card / accordion:
  - Header: Severity badge, Rule ID (`CWE-089`), Rule Title (`SQL Injection`), File URI (`src/auth.py`), Line number (`:42`), and Function name (`verify_user`).
  - Metadata row: MITRE ATT&CK badges (`T1190`), CAPEC badges (`CAPEC-66`).
  - Message body: Explanatory description of the vulnerability.
  - **Interactive Dataflow Stepper**:
    - Ordered breadcrumbs / vertical timeline for every step in `codeFlows[0].threadFlows[0].locations`.
    - Step 1 [Source]: Parameter / Entrypoint origin with line number.
    - Step 2..N-1 [Propagator]: Assignments, helper calls, parameter bindings.
    - Step N [Sink]: Final physical sink location with execution description.

### User Story 5: MITRE ATT&CK & CAPEC Taxonomy Matrix
- A dedicated collapsible section summarizing detection coverage mapped across:
  - MITRE ATT&CK Enterprise techniques (`T1190`, `T1059`, `T1083`, `T1005`, `T1552.001`, etc.)
  - CAPEC Attack Patterns (`CAPEC-66`, `CAPEC-126`, `CAPEC-650`, etc.)
  - Count of findings associated with each technique.

### User Story 6: Self-Contained Offline Architecture & Styling
- 100% embedded modern CSS with CSS variables for responsive design and clean dark/light mode aesthetics.
- Embedded vanilla JavaScript (no npm, no React/Vue/jQuery, no CDN scripts).
- Works completely offline in air-gapped developer workstations and CI runners.

---

## 3. Architecture & Data Model

### Module Location
- [`src/report/html.rs`](file:///home/bill/src/flowscope/src/report/html.rs)
- Exported in [`src/report/mod.rs`](file:///home/bill/src/flowscope/src/report/mod.rs) as `pub fn render_html(run: &ScanRun, rules: &RuleSet, roots: &[PathBuf]) -> String`.
- Also supported from SARIF parsing in [`src/report/html.rs`](file:///home/bill/src/flowscope/src/report/html.rs) via `pub fn render_html_from_sarif_json(sarif_json: &str) -> Result<String, String>`.

### Data Flow

```
+------------------+     +--------------------+     +---------------------+
| ScanRun / Engine | --> | src/report/html.rs | --> | Self-Contained HTML |
+------------------+     +--------------------+     +---------------------+
                                   ^
                                   |
                         +-------------------+
                         | rules/RuleSet     |
                         | (Taxa / Mappings) |
                         +-------------------+
```

---

## 4. Acceptance Criteria & Test Matrix

1. **CLI Flag Support**: `flowscope scan <path> --format html` exits with code 0 and emits HTML starting with `<!DOCTYPE html>`.
2. **File Output**: `flowscope scan <path> --format html --output out.html` creates `out.html` containing valid HTML with embedded CSS and JS.
3. **Report Subcommand**: `flowscope report findings.sarif --format html --output out.html` converts existing SARIF into identical HTML dashboard.
4. **Clean Run (0 Findings)**: HTML displays "No vulnerabilities detected" hero with green badge.
5. **Multi-Finding Run**: Correctly renders all findings, severity badges, step counts, and dataflow timelines.
6. **Air-Gapped / Zero CDN Check**: HTML contains no `http://` or `https://` script/stylesheet includes.
7. **Interactive Search & Filter**: JavaScript filter functions dynamically update visible finding cards and match counts.
8. **100% Test Suite Pass**: All existing 85 test suites pass; new unit and integration tests added under `tests/integration/us_html_dashboard.rs`.

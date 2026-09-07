# Phase 1 Data Model: Human-Readable Report Rendering

Entities this feature adds. It introduces **no new fields** on any existing model
(`engine::model::{ScanRun, Finding, CoverageGapFinding, ScanError, CodeFlowStep}`) — every entity
below is a pure rendering of data those types already carry (research.md #2-3, #10).

## MarkdownReport (rendering output, not a stored struct)

The string `render_markdown` produces from one `ScanRun`. Structurally, one section per:

| Source | Rendered as |
|---|---|
| Each `Finding` | A heading (CWE ID + short description), its file/function/line, and both Flow Diagram forms (research.md #3-5) |
| Each `CoverageGapFinding` | A distinctly-labeled section — never rendered under the same heading style as a `Finding`, mirroring SARIF's own notification-vs-result distinction (FR-003) |
| Each `ScanError` | A distinctly-labeled "could not be scanned" section (mirrors SARIF's own `toolExecutionNotifications` for a parse/read error) |
| Zero findings | An explicit "no findings" statement (FR-004) — never an empty document |

## Flow Diagram (rendering output, not a stored struct)

One finding's `code_flow: Vec<CodeFlowStep>` (`Finding.code_flow`, unchanged, always ≥ 2 entries —
research.md #1), rendered in one of two forms:

| Form | Produced by | Shape |
|---|---|---|
| ASCII | `diagram::render_ascii(&finding.code_flow)` | A vertical chain of bordered text boxes, one per step, connected by `\|`/`v` (research.md #4) |
| Mermaid | `diagram::render_mermaid(&finding.code_flow)` | A ` ```mermaid ` fenced `flowchart TD` block, one node per step, `-->` edges in path order (research.md #5) |

Both forms read the *same* `CodeFlowStep` sequence — neither infers, reorders, or drops a step the
other doesn't also show (SC-002). Each rendered node/box shows exactly what
`CodeFlowStep`/`sarif::serialize`'s own message-embedding already computes for that step
(message, function, file, and — when the scan spans more than one package/service,
Phase 4/5's own `roots.len() > 1` gate, unchanged here — its package/service label too).

## Diagram Format

An enum-shaped selector, not a stored type: `Ascii | Mermaid` — which of the two Flow Diagram
renderers `diagram::render_ascii`/`render_mermaid` (or the standalone diagram CLI entry point,
User Story 3) is asked to produce.

## Standalone Diagram Request (User Story 3 only)

The narrow input the standalone diagram entry point (research.md #6) accepts — not a stored
struct, just the two pieces of information it needs:

| Field | Meaning |
|---|---|
| `sarif_path` | A previously-produced SARIF file (`--format sarif`'s own output) to read one result's `codeFlows` from. |
| `finding_selector` | Which result within that file to render — its zero-based index (the exact selector shape is a task-level design detail, per spec.md's Assumptions). |
| `format` | `Diagram Format` — which rendering to produce. |

Parsing this path never touches flowscope's own `Finding`/`CodeFlowStep` types directly — it reads
generic `serde_json::Value` out of the SARIF document's own `codeFlows[].threadFlows[].locations[]`
shape (`contracts/cli-interface-addendum.md` from Phase 3/4/5, unchanged) and maps each location's
already-embedded message/file/line text straight into the same two renderers, so item 3's "one
data source, two renderers" guarantee holds here too — just fed from parsed SARIF instead of a
live `Finding`, matching research.md #6's rationale for why this one entry point is the exception
to "never round-trip through SARIF."

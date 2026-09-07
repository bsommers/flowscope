# Feature Specification: Human-Readable Report Rendering — Flow Diagrams and Markdown Reports

**Feature Branch**: `010-report-rendering`

**Created**: 2026-09-06

**Status**: Draft

**Input**: User request, raised while Phase 5 (`specs/008-cross-service-http-taint`) was mid-
implementation: "add to the plan a way to emit ascii and Mermaid diagram from the flow analysis...
do we have an ability to render Markdown reports, too? if not, add that. and link diagrams if
applicable." Verified directly before drafting: flowscope has no Markdown, ASCII-diagram, or
Mermaid-diagram rendering capability today — `src/sarif/` is the only output module, and
`--format` (`src/cli/args.rs`) currently accepts only `"sarif"`, though its own doc comment already
says it is "reserved for forward compatibility," anticipating exactly this kind of addition.

This is a downstream, non-detection feature — like `specs/002-capec-attack-annotation` and
`specs/003-ai-remediation-coordinator`, it consumes findings flowscope already produces and adds
no new detection logic, so it is independent of and does not block or depend on the taint-detection
roadmap phases (BETTER_SCANNER.md §5.7). Per this project's own "each phase independently
shippable... before the next begins" discipline (constitution Development Workflow), this is
tracked as its own feature and picked up after Phase 5 (`specs/008`) ships, not built concurrently
with it.

## Settled scope decision

**SARIF remains the required, canonical output (constitution Principle VI, unchanged).** This
feature adds `--format markdown` as an explicit, opt-in alternative to the existing (and still
default) `--format sarif` — never a replacement, never a change to default behavior. A Markdown
report and its embedded diagrams are a *rendering* of findings flowscope already produced, not a
new source of truth; the SARIF document remains what every existing/future consumer (CI tooling,
`006-evaluation-harness`, a future `002`/`003`) reads.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Read a scan's findings as a Markdown report instead of raw SARIF (Priority: P1)

A security engineer who just ran a scan wants to read the results directly — in a pull request
comment, a wiki page, or just in a terminal pager — without a SARIF viewer or `jq` pipeline
translating the JSON into something readable.

**Why this priority**: this is the entire reason the feature exists — every other capability
(diagrams) exists to make this report richer, not to stand alone.

**Independent Test**: Run a scan producing at least one finding with `--format markdown`, and
confirm the output is a well-formed Markdown document — not JSON — listing every finding with its
CWE, a human-readable description, the affected file(s), and its full source-to-sink path in
reading order.

**Acceptance Scenarios**:

1. **Given** a scan that produces one or more findings, **When** run with `--format markdown`,
   **Then** the output is a Markdown document (not SARIF JSON) with one clearly delimited section
   per finding, each showing its CWE ID, description, and the file(s)/function(s)/line(s)
   involved.
2. **Given** a scan that produces zero findings, **When** run with `--format markdown`, **Then**
   the output is a valid Markdown document that clearly states no findings were found — never an
   empty file, never an error.
3. **Given** a scan that produces both findings and a coverage-gap notification, **When** run with
   `--format markdown`, **Then** the coverage gap is shown in the report distinctly from a
   vulnerability finding — never conflated, mirroring SARIF's own existing distinction (spec
   precedent: `contracts/coverage-gap-output.md` from earlier phases).
4. **Given** `--format markdown` and `--output <path>`, **When** the scan completes, **Then** the
   Markdown document is written to `<path>` instead of stdout, exactly mirroring how `--output`
   already behaves for SARIF today.

---

### User Story 2 - See each finding's path as a visual diagram, not just a table (Priority: P2)

A reviewer looking at a specific finding wants to see the source-to-sink path as a diagram — a
sequence of boxes/arrows showing where the untrusted data entered, each place it crossed a
function, file, package, or service boundary (per whichever taint-detection phases are active),
and where it reached the dangerous operation — because a visual flow is faster to verify at a
glance than reading a list of steps line by line, especially for a long cross-boundary chain.

**Why this priority**: refines User Story 1's report rather than standing alone — a diagram of a
path is only useful once the report containing that path already exists.

**Independent Test**: Take a finding whose path spans at least two steps and confirm the Markdown
report includes both an ASCII rendering of its path (readable in a plain-text/terminal context
with no Markdown renderer) and a Mermaid diagram block (renders as a flowchart in any
Mermaid-aware viewer, including GitHub's own Markdown rendering), and that both depict the exact
same steps, in the exact same order, as the finding's own path already does.

**Acceptance Scenarios**:

1. **Given** a finding whose path has two or more steps, **When** the Markdown report is
   generated, **Then** it includes an ASCII diagram of that path readable as plain text (no
   Markdown/Mermaid rendering required) showing every step in order.
2. **Given** the same finding, **When** the Markdown report is generated, **Then** it also
   includes a Mermaid diagram block depicting the identical path — same steps, same order — as a
   flowchart.
3. **Given** a finding whose path spans multiple files, packages, or services (per whichever of
   Phase 3/4/5's capabilities are active for that scan), **When** either diagram is rendered,
   **Then** each step visibly identifies which file/package/service it belongs to, not just its
   line — mirroring the same per-step identification already present in the underlying SARIF
   output (Phase 3/4/5's own `CodeFlowStep` extensions).
4. **Given** a finding with the simplest possible path (a single-function finding, Phase 1's own
   shape — a source step and a sink step, `Finding.code_flow`'s own enforced minimum of two
   entries, never fewer), **When** the diagrams are generated, **Then** they still render
   correctly as a minimal two-node diagram — never omitted, never an error, just proportionally
   simple.

---

### User Story 3 - Get a finding's diagram on its own, without the full report (Priority: P3)

A user integrating flowscope's output into another tool or document (e.g. embedding one specific
finding's flow into an incident write-up) wants just that finding's diagram, in just one format,
without generating or parsing the whole Markdown report.

**Why this priority**: a convenience/integration angle on top of User Stories 1-2's own delivered
capability — useful, but the report itself is what most users need first.

**Independent Test**: Given a completed scan's SARIF output and a specific finding identifier,
generate only that finding's diagram, in only the requested format (ASCII or Mermaid), and confirm
it matches exactly what User Story 2's full-report rendering would have produced for that same
finding.

**Acceptance Scenarios**:

1. **Given** a prior scan's SARIF output and a way to identify one specific finding within it,
   **When** a diagram is requested for just that finding in one specific format, **Then** the
   output is exactly that one diagram, in exactly that format, matching what the full Markdown
   report would embed for the same finding.
2. **Given** an identifier that doesn't match any finding in the given SARIF output, **When** a
   diagram is requested for it, **Then** the tool reports a clear error — never a fabricated or
   empty diagram.

---

### Edge Cases

- What happens when a finding's message text contains characters with special meaning in Markdown
  (e.g. `|`, `` ` ``, `<`) or in Mermaid's own syntax? They are escaped so the report and diagrams
  still render correctly — never break the surrounding document's structure.
- What happens when `--format markdown` is combined with a scan that fails entirely (every file
  unparseable, per Phase 1's existing FR-008 exit-code-1 case)? The Markdown report still
  generates, clearly stating that every input failed to parse — mirroring SARIF's own existing
  partial-failure reporting (`contracts/partial-failure-sarif.md` precedent from earlier phases),
  never silently producing an empty or misleading report.
- What happens for a very long or very deep (many-step) path? The diagram still renders completely
  — no truncation — since the same underlying path is already fully reported in SARIF; a
  human-readability format must not lose information the machine-readable one already provides.
- What happens when two different findings happen to share the same file/function/line at
  different points in their own distinct paths? Each finding's diagram is generated independently
  from its own path only — never merged or cross-linked with another finding's diagram.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: System MUST support `--format markdown` as an alternative to the existing (and still
  default) `--format sarif`, producing a Markdown document instead of SARIF JSON for the same scan.
- **FR-002**: The Markdown report MUST include, for every finding, its CWE ID, a human-readable
  description, and the file(s)/function(s)/line(s) its path involves — the same information
  content already present in that finding's SARIF representation, never less.
- **FR-003**: The Markdown report MUST distinguish a coverage-gap notification from a vulnerability
  finding, never conflating the two, mirroring SARIF's own existing distinction.
- **FR-004**: The Markdown report MUST render correctly (a valid, clearly-stated "no findings"
  document) when a scan produces zero findings.
- **FR-005**: System MUST render each finding's source-to-sink path as an ASCII diagram, readable
  as plain text with no Markdown or Mermaid rendering required, showing every step in the path's
  own true order.
- **FR-006**: System MUST render each finding's source-to-sink path as a Mermaid diagram block,
  depicting the identical steps and order as the ASCII diagram and the finding's own underlying
  path — both diagrams and the underlying data MUST always agree; neither is a separate source of
  truth.
- **FR-007**: Both diagram forms MUST identify, per step, whichever of file/function/package/
  service labels the underlying finding's path already carries (Phase 1-5, whichever are active
  for a given scan) — never less detail than the SARIF output already provides for that step.
- **FR-008**: The Markdown report MUST embed or link both diagram forms for every finding,
  regardless of path length — including the simplest, minimal two-step (single-function) case
  (`Finding.code_flow`'s own enforced minimum), which still renders a diagram, proportionally
  simple, never omitted.
- **FR-009**: System MUST support generating one finding's diagram, in one requested format
  (ASCII or Mermaid), independent of generating the full Markdown report — given a prior scan's
  SARIF output and a way to identify one finding within it.
- **FR-010**: Requesting a diagram for a finding identifier that doesn't exist in the given SARIF
  input MUST produce a clear error, never a fabricated or empty diagram.
- **FR-011**: `--output <path>` MUST work identically for `--format markdown` as it already does
  for `--format sarif` — writing to the given path instead of stdout.
- **FR-012**: Markdown and Mermaid special characters in a finding's own message text MUST be
  escaped so they never break the surrounding report or diagram's structure.
- **FR-013**: This feature MUST NOT change SARIF output in any way, and MUST NOT change
  `--format sarif`'s status as the default — `--format markdown` is strictly additive and opt-in
  (constitution Principle VI, unchanged).

### Key Entities

- **Markdown Report**: A human-readable rendering of one scan's complete findings (and coverage
  gaps), generated from the same underlying `ScanRun`/`Finding` data SARIF serialization already
  consumes — never a second, independently-computed source of truth.
- **Flow Diagram**: A visual rendering of one finding's existing source-to-sink path (its ordered
  `CodeFlowStep` sequence), in one of two forms — ASCII (plain-text boxes/arrows) or Mermaid (a
  `flowchart` block) — both depicting the exact same steps, in the exact same order, as the
  finding's own path.
- **Diagram Format**: One of `ascii` or `mermaid` — the two forms a Flow Diagram can be rendered
  in, independently selectable for the standalone-diagram capability (User Story 3).

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A reviewer can read a scan's complete findings from the Markdown report alone,
  without consulting the SARIF output, and identify the same CWE, location, and path information
  the SARIF output itself contains.
- **SC-002**: For any finding, the ASCII diagram, the Mermaid diagram, and the finding's own
  underlying path always show the identical sequence of steps — never inconsistent with each
  other, verified automatically, not just by visual inspection.
- **SC-003**: A Mermaid diagram generated by this feature renders without a syntax error in a
  standard Mermaid-compatible viewer (e.g. GitHub's own Markdown rendering) for every finding
  shape flowscope can currently produce (single-function through the deepest cross-service chain
  Phase 5 supports).
- **SC-004**: Running with `--format markdown` on a scan that already passes with `--format sarif`
  never fails, crashes, or silently drops a finding present in the SARIF output.
- **SC-005**: A single finding's diagram, requested standalone (User Story 3), is byte-for-byte
  identical to that same finding's diagram as embedded in the full Markdown report.

## Assumptions

- SARIF remains the default and constitutionally-required format (Principle VI) — `--format
  markdown` is additive, exercising `src/cli/args.rs`'s own already-anticipated "reserved for
  forward compatibility" extension point, not a redesign of the existing output contract.
- This feature reads the same internal `ScanRun`/`Finding`/`CodeFlowStep` model SARIF serialization
  already reads (`src/engine/model.rs`) — it does not need to parse flowscope's own SARIF output
  back in for the primary `--format markdown` path; User Story 3's standalone-diagram capability,
  by contrast, explicitly operates on a prior scan's SARIF *output* as its input (a different, and
  narrower, entry point), since that is the natural interchange point for a separate tool/document
  workflow.
- Diagram layout algorithm details (exact ASCII box-drawing characters, exact Mermaid node ID
  scheme) are implementation decisions for planning, not fixed by this spec — mirroring this
  project's own precedent (e.g. Phase 3/4's exact resolution-algorithm mechanics) of leaving
  presentation/algorithm specifics to the planning phase.
- This feature adds no new dependency in principle beyond what generating plain text/Markdown
  requires — Mermaid's own rendering happens in the *viewer* (GitHub, a documentation tool, this
  project's own artifact tooling), never inside flowscope itself; flowscope only ever emits valid
  Mermaid *source* text, never rasterizes or validates it visually.
- This feature does not add a new subcommand — it extends the existing `scan` command's `--format`
  flag (FR-001) and, for User Story 3's standalone-diagram capability, is expected to add one
  narrow, separate CLI entry point consuming a prior SARIF file — exact shape (a new subcommand vs.
  a flag on `scan`) is left to planning.
- This feature does not extend `006-evaluation-harness` to consume or validate Markdown/diagram
  output — that harness's own scope remains SARIF-based; a separate, unscoped follow-up if ever
  needed.
- This feature is independent of `specs/009-cross-service-grpc-taint` (the deferred gRPC
  increment) — it renders whatever findings exist today and will render gRPC-linked findings once
  that increment ships, without needing changes of its own, since it only ever reads the existing
  `Finding`/`CodeFlowStep` model, not phase-specific internals.

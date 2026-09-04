# Feature Specification: Single-Function Taint Detection

**Feature Branch**: `001-single-function-taint`

**Created**: 2026-09-03

**Status**: Draft

**Input**: User description: "read from @BETTER_SCANNER.md" — Phase 1 of the taintscope roadmap
(BETTER_SCANNER.md §5.7): single-function semantic taint detection, the first phase that delivers
new detection capability beyond baseline pattern parity.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Flag real taint flows, not just risky-looking calls (Priority: P1)

A security engineer scans a codebase and wants findings only where untrusted data actually reaches
a dangerous operation — not every occurrence of a risky-looking API call regardless of whether it
was already validated.

**Why this priority**: This is the direct fix for the largest documented failure mode motivating
this project (BETTER_SCANNER.md §1.2): existing pattern-based scanners fire on already-validated
code because they cannot see that a check earlier in the function neutralized the risk. Without
this, the tool offers no improvement over the scanners it's meant to replace.

**Independent Test**: Run the scanner against a small set of paired code samples — one vulnerable
(untrusted input reaches a dangerous operation unmodified) and one safe (the same operation, but
fed only validated/fixed-structure input) — and confirm the vulnerable sample produces a finding
while the safe sample does not.

**Acceptance Scenarios**:

1. **Given** a function where data from an untrusted source flows, unmodified, into a dangerous
   operation, **When** the scanner analyzes that function, **Then** it reports a finding for that
   function.
2. **Given** a function where data from an untrusted source passes through a recognized sanitizing
   step before reaching a dangerous operation, **When** the scanner analyzes that function,
   **Then** it reports no finding for that data flow.
3. **Given** a function that contains both an untrusted source and a dangerous operation, but no
   data-flow connection between them, **When** the scanner analyzes that function, **Then** it
   reports no finding.

---

### User Story 2 - Consume results without a remapping step (Priority: P2)

A security engineer wants to feed scan results directly into their existing SARIF-based tooling
(dashboards, CI gates, ticketing integrations) without writing a translation layer from a
tool-specific finding code to a standard vulnerability identifier.

**Why this priority**: Every scanner evaluated in the motivating benchmark required an explicit,
tool-specific remapping step before its output could even be scored or consumed (BETTER_SCANNER.md
§1.3). Removing that step is a low-risk, high-value fix independent of detection quality itself.

**Independent Test**: Run the scanner against a code sample with a known finding and confirm the
output is a valid SARIF v2.1.0 document whose result identifies the vulnerability class using a
standard CWE identifier, consumable by an off-the-shelf SARIF viewer with no post-processing.

**Acceptance Scenarios**:

1. **Given** a completed scan with at least one finding, **When** the results are produced,
   **Then** they are emitted as a single valid SARIF v2.1.0 document.
2. **Given** a finding in that document, **When** its rule identifier is inspected, **Then** it is
   a CWE identifier, not a scanner-internal code.

---

### User Story 3 - See why a finding fired (Priority: P3)

A security engineer investigating a finding wants to see the full path data took from where it
entered the function to where it reached the dangerous operation, so they can judge whether it's a
real issue without re-tracing the logic by hand.

**Why this priority**: Explainability is a stated project goal (BETTER_SCANNER.md §3) and a
continuation of unfinished work from the motivating benchmark, but it is a refinement of a finding
that already exists from User Story 1 — it adds no new detections on its own.

**Independent Test**: Take a finding produced by User Story 1's scenario 1 and confirm the report
includes every intermediate step of the data flow (not only the source and the final dangerous
operation) in the order data actually moved through them.

**Acceptance Scenarios**:

1. **Given** a finding involving an intermediate assignment between the source and the dangerous
   operation, **When** the finding is reported, **Then** the intermediate step appears in the
   reported path in its correct order.

---

### Edge Cases

- What happens when tainted data is sanitized and then a *different* untrusted assignment re-taints
  the same variable before it reaches the dangerous operation? The later, unsanitized taint MUST
  still produce a finding.
- How does the system handle a single tainted value that reaches more than one dangerous operation
  within the same function? Each distinct source-to-sink path MUST be reported as its own finding.
- How does the system handle a source file that fails to parse? That file MUST be reported as a
  scan error and MUST NOT prevent the rest of the requested files from being analyzed.
- How does the system handle a function where a tainted value reaches a dangerous operation via one
  conditional branch but is sanitized on every other branch? The reachable, unsanitized branch MUST
  still produce a finding.
- What happens when a scan is run twice against unchanged input? Both runs MUST produce identical
  findings.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: System MUST analyze a function's body and detect when data originating from a
  recognized untrusted source reaches a recognized dangerous operation within that same function.
- **FR-002**: System MUST suppress a finding for a given data flow when a recognized sanitizing
  step lies on the path between the source and the dangerous operation.
- **FR-003**: System MUST NOT report a finding when a source and a dangerous operation are both
  present in a function but no data-flow path connects them.
- **FR-004**: System MUST tag every finding with a CWE identifier as its native rule identifier,
  with no separate remapping step required to interpret it.
- **FR-005**: System MUST emit scan results as a single SARIF v2.1.0 document.
- **FR-006**: Each finding MUST include the complete, ordered sequence of locations data passed
  through from the source to the dangerous operation, not only the final location.
- **FR-007**: System MUST produce identical findings when run repeatedly against unchanged input.
- **FR-008**: System MUST report a file it cannot parse as a scan error scoped to that file and
  continue analyzing the remaining requested files.
- **FR-009**: Users MUST be able to request a scan of one or more source files or directories in a
  single invocation and receive one consolidated report covering all of them.
- **FR-010**: System MUST reach its finding decisions (source-to-sink reachability) through
  deterministic, symbolic analysis rather than probabilistic or model-driven inference.
- **FR-011**: This feature MUST cover data flows within a single function only; data flows that
  cross function, file, or module boundaries are out of scope for this feature.
- **FR-012**: System MUST initially detect findings for the full set of taint-flow-shaped
  vulnerability classes (source data reaching a dangerous operation) present in the synth
  benchmark corpus, with the exact CWE list enumerated during planning. Vulnerability classes
  that are not source-to-sink shaped (e.g., missing-authorization or other business-logic-absence
  issues) are out of scope for this feature regardless of corpus coverage, since a taint-flow
  engine has no mechanism to detect the absence of a check.

### Key Entities *(include if feature involves data)*

- **Finding**: a single reported issue. Attributes: CWE identifier, human-readable message, the
  function and file it was found in, and the ordered source-to-sink path that produced it.
- **Detection Rule**: a declarative definition of what counts as an untrusted source, a
  taint-carrying step, a sanitizing step, or a dangerous operation, associated with the CWE
  class(es) it is relevant to. Rules are authored content, not data the scanner infers at runtime.
- **Scan Run**: one invocation of the scanner over a requested set of files or directories.
  Produces a single report containing zero or more Findings plus zero or more per-file scan
  errors (e.g., unparseable files).

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: On a curated set of paired vulnerable/safe code samples for each in-scope
  vulnerability class, the scanner reports a finding for every vulnerable sample and no finding
  for any safe sample whose only difference is added validation (the false-positive class this
  feature exists to fix).
- **SC-002**: Precision, recall, and false-positive rate (on validated/safe code) are measured
  against a held-out evaluation set and reported for this feature, per constitution Principle IV
  and the Development Workflow & Quality Gates section. This feature intentionally does not fix a
  numeric pass/fail threshold — BETTER_SCANNER.md §8 treats that threshold as needing empirical
  measurement, not an assumption — so the binding numeric bar is established by a dedicated
  evaluation-methodology feature rather than invented here.
- **SC-003**: Every scan run's findings are reproducible: repeating a scan against unchanged input
  never adds, removes, or alters a finding.
- **SC-004**: A security engineer can determine why any single finding fired — the full source-to-
  sink path — without inspecting the scanner's internal logic or re-deriving the flow by hand.
- **SC-005**: A scan invocation covering multiple files completes and reports results for every
  parseable file even when one or more other files in the same invocation fail to parse.

## Assumptions

- This feature covers intraprocedural (single-function) analysis only; cross-function,
  cross-file, and cross-module analysis are later roadmap phases (BETTER_SCANNER.md §5.7,
  Phases 2-4) and are explicitly out of scope here.
- A single target implementation language is sufficient to deliver this feature end-to-end; the
  specific language is decided separately through the project's per-component language-selection
  process (constitution Principle II) and does not change any requirement in this specification.
- Initial detection rules (sources, sanitizers, sinks, propagators) are hand-authored and
  CWE-tagged from documented vulnerability patterns, not learned or inferred at runtime
  (constitution Principle III).
- The scanner is invoked as a standalone tool (local run or CI step) against source code the
  caller already has access to; it is not a hosted scanning service and does not perform dynamic
  analysis (BETTER_SCANNER.md §4 non-goals).
- The synth benchmark corpus (`bsommers/synth`) may be used as an early smoke test for this
  feature but is not itself the basis for the quantitative threshold in SC-002 (constitution
  Principle IV).
- The exact CWE list satisfying FR-012 (synth's taint-flow-shaped classes) is enumerated as part
  of `/speckit-plan`'s research artifacts, not fixed in this specification.
- The numeric acceptance threshold deferred by SC-002 is expected to be defined by a separate,
  dedicated evaluation-methodology feature, informed by measurement against the held-out set
  described in constitution Principle IV — not retrofitted onto this feature after the fact.

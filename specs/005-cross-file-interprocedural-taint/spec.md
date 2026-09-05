# Feature Specification: Cross-File Interprocedural Taint via a Naming Environment

**Feature Branch**: `005-cross-file-interprocedural-taint`

**Created**: 2026-09-04

**Status**: Draft

**Input**: User description: "Phase 3" — Phase 3 of the flowscope roadmap (BETTER_SCANNER.md
§5.7): cross-file, same-package/module interprocedural taint detection via a naming environment,
extending Phase 2's intra-file function-summary composition
(`004-intrafile-function-summaries`) across file boundaries within one scan.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Flag taint that crosses a file boundary through an imported function (Priority: P1)

A security engineer scans a directory of source files and wants a finding when untrusted data
reaches a dangerous operation even when the source and the sink are in different files, connected
by an ordinary `import` — for example, a request-handling file imports and calls a helper defined
in a separate "utils" file, and that helper is the one that performs the dangerous operation or
returns tainted data back across the import.

**Why this priority**: Phase 2 only sees taint flows composed within one file
(`004-intrafile-function-summaries`). Splitting a request handler from its helper functions
across files (e.g. `handlers.py` importing from `utils.py`) is one of the most common real-world
Python project shapes — every same-file-only flow Phase 2 already catches has a same-shape
cross-file sibling this phase exists to close, and it's the direct continuation of the
false-negative gap the roadmap's Phase 3 exists to close (BETTER_SCANNER.md §5.7).

**Independent Test**: Run the scanner against two files scanned together in one invocation, where
one file imports and calls a function from the other, and that function performs a dangerous
operation on (or returns tainted data derived from) its argument, and confirm a finding is
reported identifying the true source-to-sink flow spanning both files.

**Acceptance Scenarios**:

1. **Given** a file that imports a function from a second file, scanned together in one
   invocation, and passes untrusted data into that imported function which uses it in a dangerous
   operation, **When** the scanner analyzes the scanned set, **Then** it reports a finding whose
   path spans both files.
2. **Given** an imported function that returns untrusted data unmodified, and an importing file
   that uses that function's return value directly in a dangerous operation, **When** the scanner
   analyzes the scanned set, **Then** it reports a finding.
3. **Given** an import of a function that is never actually reached by untrusted data, **When**
   the scanner analyzes the scanned set, **Then** it reports no finding for that import.
4. **Given** a chain of imports of any depth (file A imports from file B, which imports from file
   C), **When** untrusted data flows through the whole chain to a dangerous operation in file C,
   **Then** the scanner reports a finding whose path spans all three files — the same
   any-depth transitive composition Phase 2 already guarantees within one file, now extended
   across files.

---

### User Story 2 - Don't flag flows a same-package sanitizer already neutralizes (Priority: P2)

A security engineer wants the scanner to recognize when an imported function fully sanitizes
untrusted data it receives, so that code which only ever uses that function's sanitized output is
not flagged — the same false-positive discipline Phase 2 already applies across a same-file
function boundary, now extended across a file boundary.

**Why this priority**: Direct cross-file analog of Phase 2's User Story 2
(`004-intrafile-function-summaries`) and the project's founding false-positive motivation
(BETTER_SCANNER.md §1.2). Ranked below User Story 1 for the same reason Phase 2's precision story
was ranked below its own detection story: a scanner with no cross-file detection at all has
nothing yet to be over-precise about.

**Independent Test**: Run the scanner against two files where an imported function fully sanitizes
the untrusted data it receives before returning it or using it, and confirm no finding is reported
for the importing file's use of that function.

**Acceptance Scenarios**:

1. **Given** an imported function that fully sanitizes an untrusted argument before using it in
   what would otherwise be a dangerous operation, **When** the scanner analyzes the scanned set,
   **Then** it reports no finding for that call.
2. **Given** an imported function that fully sanitizes an untrusted argument before returning it,
   and an importing file that uses only that sanitized return value in a dangerous operation,
   **When** the scanner analyzes the scanned set, **Then** it reports no finding.
3. **Given** an imported function that sanitizes one of two parameters but not the other, and an
   importing file that passes untrusted data into the unsanitized parameter which the imported
   function then uses in a dangerous operation, **When** the scanner analyzes the scanned set,
   **Then** it reports a finding.

---

### User Story 3 - See the full path across file boundaries (Priority: P3)

A security engineer investigating a cross-file finding wants to see every step data took, in true
order, including which file each step occurred in, so they can judge whether it's real without
manually opening every file and tracing the imports by hand.

**Why this priority**: Continues Phase 2's User Story 3 explainability goal
(`004-intrafile-function-summaries`) and BETTER_SCANNER.md §3, but only has something new to show
once User Story 1 produces cross-file findings at all.

**Independent Test**: Take a finding produced by User Story 1's first acceptance scenario and
confirm the report's path includes, for every step, both the file and the function it occurred
in, in true execution order.

**Acceptance Scenarios**:

1. **Given** a finding whose source and sink are in different files, **When** the finding's path
   is inspected, **Then** every step identifies both its file and its function, in order, with no
   step omitted.
2. **Given** a finding entirely within one file (no cross-file flow, whether same-function or
   composed across same-file calls per Phase 2), **When** the finding's path is inspected,
   **Then** it is unaffected by this feature and matches Phase 2's existing behavior.

---

### Edge Cases

- What happens when two scanned files import from each other (a same-scan-set import cycle,
  mirroring Phase 2's same-file recursion edge case)? The scanner must not loop indefinitely or
  crash, and must still produce whatever findings are determinable from the flow.
- What happens when an import names a module or package that is not part of the current scan's
  input files (a standard-library import, a third-party/installed package, or simply a file the
  user didn't include in this invocation)? It is treated exactly like Phase 2's existing
  unresolved-call case — the scanner's prior behavior for that call is unchanged, not a coverage
  gap, since routing every external import through the coverage-gap mechanism would fire on
  nearly every real file.
- What happens when the same imported function is called from multiple files, or multiple times
  within one importing file, only some of which pass untrusted data? Each call site is judged on
  its own actual arguments, consistent with Phase 2's existing per-call-site independence.
- What happens when an import's target name is ambiguous or cannot be resolved to a single
  scanned file with confidence (for example, two scanned files could plausibly satisfy the same
  import path)? It is handled the same way as an unresolvable indirect call in Phase 2 — treated
  as an unresolved target, never guessed.
- What happens when a file is scanned on its own, without the file(s) it imports from also being
  part of that invocation? The import cannot be resolved within this scan and is treated the same
  as an external/unresolved import.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: System MUST detect a taint flow in which untrusted data is passed as an argument
  from a file to a function it imports from another file scanned in the same invocation, and
  reaches a dangerous operation inside that imported function — including chains that pass
  through further imports of any depth, consistent with Phase 2's any-depth composition.
- **FR-002**: System MUST detect a taint flow in which an imported function (or a chain of such
  functions, of any depth, across files) returns untrusted data unmodified, and the importing
  file uses that returned value in a dangerous operation.
- **FR-003**: System MUST recognize when an imported function fully sanitizes untrusted data it
  receives — whether the data is then used internally or returned — so that importing files
  relying only on the sanitized result are not flagged.
- **FR-004**: System MUST resolve an `import` to the specific scanned file that defines the
  imported name when that file is part of the current scan's inputs, and MUST NOT guess a
  resolution when more than one scanned file could plausibly satisfy the same import.
- **FR-005**: System MUST evaluate each call site of an imported function independently, using
  that call site's actual arguments, consistent with Phase 2's existing per-call-site
  independence — extended across files, not just within one.
- **FR-006**: System MUST handle files that import from each other, directly or in a cycle,
  without failing to terminate or crashing the scan.
- **FR-007**: When the scanner cannot complete cross-file analysis for a function or import chain
  within its complexity bounds, it MUST report an explicit, distinguishable coverage-gap finding
  for the affected function, consistent with and extending Phase 2's existing coverage-gap
  mechanism (FR-006 there) to the cross-file scope.
- **FR-008**: An import that cannot be resolved to *exactly one* file within the current scan's
  inputs — because no scanned file matches (an external/standard-library/third-party import, or
  an import target excluded from this invocation), or because more than one scanned file
  plausibly could (FR-004's no-guessing rule) — MUST continue to be handled exactly as Phase 2
  already handles an unresolved call today, unchanged by this feature — never a coverage gap in
  either case.
- **FR-009**: Findings produced entirely within a single file (whether single-function or composed
  across same-file calls per Phase 2) MUST continue to match Phase 2's existing behavior
  (`004-intrafile-function-summaries`) unchanged by this feature.
- **FR-010**: Every finding whose source and sink are in different files MUST report an ordered,
  complete path spanning every file and function in the chain — the point data entered, each
  call that crosses a file (or function) boundary, and the sink — consistent with Phase 2's
  existing path requirement, extended to identify the file of every step.
- **FR-011**: Re-analyzing a scan in which no involved file's source changed, and none of whose
  imported functions' summaries changed, MUST reuse previously computed results rather than
  recomputing them from scratch, consistent with and extending Phase 2's existing incremental
  re-analysis (FR-010 there) across the file boundary.

### Key Entities

- **Naming Environment**: A mapping, built once per scan, from an imported name used in one
  scanned file to the specific function definition in another scanned file it refers to (or to
  "unresolved," when the import's target isn't part of the current scan's inputs or can't be
  resolved with confidence). This is the mechanism that lets Phase 2's existing per-function
  `Function Summary` composition (`004-intrafile-function-summaries`) cross a file boundary.
- **Cross-File Call Site**: The point in an importing file where an imported function is invoked,
  linking the caller's actual arguments to the callee's function summary — the cross-file analog
  of Phase 2's `Call Site`, resolved through the Naming Environment instead of a same-file lookup.
- **Coverage-Gap Finding**: Unchanged in kind from Phase 2 (`004-intrafile-function-summaries`) —
  its scope now also covers cross-file call chains that cannot be completed within complexity
  bounds, not only same-file ones.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: On an evaluation corpus of paired vulnerable/safe multi-file samples — a caller file
  and a callee file scanned together, including both direct import pairs and import chains of
  three or more files — the scanner reports a finding for every vulnerable sample where the
  source and sink are split across an import.
- **SC-002**: On that same corpus, the scanner reports zero findings for safe samples where an
  imported function fully sanitizes the data before it would otherwise reach a dangerous
  operation — matching Phase 2's zero-false-positive discipline on validated code, now extended
  across a file boundary.
- **SC-003**: A security engineer reviewing a cross-file finding can identify the complete
  source-to-sink path — including which file each step occurred in — by reading the report alone,
  without opening the source files to manually trace the imports.
- **SC-004**: Re-scanning a set of files with no source changes since the prior run does not
  require redoing the analysis work already completed on that run — scan cost tracks the size of
  what changed, not the size of the whole scanned set.
- **SC-005**: When any function's cross-file analysis cannot be completed within the scanner's
  complexity bounds, the engineer sees an explicit indication of which function was affected,
  distinguishable from both a vulnerability finding and a clean result.

## Assumptions

- This feature composes Phase 2's existing per-function `FunctionSummary` mechanism
  (`004-intrafile-function-summaries`) across files; it does not change how a single function's
  own body is analyzed, only how far a summary's composition can reach.
- "Same-package/module" scope (BETTER_SCANNER.md §5.7) is interpreted as: the naming environment
  resolves imports only among the files included in the current scan invocation. Resolving an
  import against Python's real module search path (installed packages, virtual environments,
  `sys.path`) is explicitly out of scope — that is cross-package/cross-module resolution, Phase
  4's stated scope (BETTER_SCANNER.md §5.7), not this phase's.
- The exact algorithm for matching an `import` statement to a specific scanned file (handling
  relative vs. absolute imports, package `__init__` conventions, aliasing) is an implementation
  decision for planning, not fixed by this spec — only the requirement that resolution is
  confident-or-unresolved, never guessed (FR-004), is in scope here.
- This feature targets the same language frontend and the same set of CWE rule classes Phase 1
  and Phase 2 already established (`001-single-function-taint`, `004-intrafile-function-summaries`);
  no new language or rule class is added.
- The `bsommers/synth` corpus's fixtures are single-file per sample (verified directly: no
  existing CWE directory contains more than one non-gold `.py` file), so SC-001/SC-002's
  evaluation corpus requires new, purpose-built multi-file paired samples — the corpus cannot be
  reused as-is for this phase's validation the way Phase 1/2 reused its single-file samples.
- Complexity-bound behavior (FR-007) and its specific numeric bound are an extension of Phase 2's
  existing, already-justified defensive safety valve, not a new concept requiring its own
  independent design decision.

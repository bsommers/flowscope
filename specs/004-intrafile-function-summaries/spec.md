# Feature Specification: Intra-File Interprocedural Taint via Function Summaries

**Feature Branch**: `004-intrafile-function-summaries`

**Created**: 2026-09-04

**Status**: Draft

**Input**: User description: "Phase 2" — Phase 2 of the flowscope roadmap (BETTER_SCANNER.md
§5.7): intra-file interprocedural taint detection via function summaries, fixing the
helper-function-indirection blind spot left by Phase 1's single-function-only scope
(`001-single-function-taint`).

## Clarifications

### Session 2026-09-04

- Q: When a source and sink are separated by more than one function call (A forwards to helper B,
  which forwards to helper C, which performs the dangerous operation), should the scanner detect
  that flow in this phase? → A: Yes — function summaries compose transitively across a chain of
  same-file calls of any depth, not just a single caller→callee hop; only chains that exceed the
  scanner's complexity bounds fall back to the coverage-gap finding (FR-006), not a silent one-hop
  limit.
- Q: Should a call to a function outside this file (e.g. a stdlib call like `os.path.join`) be
  reported as a coverage gap, or keep behaving exactly as it does in the already-shipped Phase 1
  scanner? → A: Keep Phase 1's existing behavior unchanged for these calls (its conservative
  taint-preserving default). The coverage-gap mechanism (FR-006) is reserved for same-file
  call-chain analysis that cannot complete within complexity bounds — never for a call simply
  being outside the file, since that would fire on nearly every real function and would violate
  FR-008's no-regression guarantee. The same reasoning extends to indirect/dynamic calls (through
  a variable or callback): this phase's IR cannot structurally tell one apart from an ordinary
  external call, so it gets the same unchanged treatment, not a coverage gap (FR-007).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Flag taint that only becomes dangerous after passing through a helper function (Priority: P1)

A security engineer scans a codebase and wants a finding when untrusted data reaches a dangerous
operation even when one or more same-file helper functions sit between the source and the sink —
for example, the entry function reads untrusted input and simply forwards it to a helper, and the
helper is the one that actually performs the dangerous operation; or the entry function calls a
helper that returns untrusted data unmodified, which the entry function then uses in a dangerous
operation itself; or the data is forwarded through a chain of two or more helper calls before
reaching the dangerous operation.

**Why this priority**: Phase 1 only sees taint flows that stay within a single function
(`001-single-function-taint`). Any source/sink pair split across a helper call is invisible to it
today — a direct continuation of the false-negative gap the roadmap's Phase 2 exists to close
(BETTER_SCANNER.md §5.7). Without this, the tool still misses a common, realistic code shape.

**Independent Test**: Run the scanner against a same-file pair of functions where an entry
function passes untrusted data into a helper function that performs a dangerous operation on it
unmodified, and confirm a finding is reported that identifies the true source-to-sink flow spanning
both functions.

**Acceptance Scenarios**:

1. **Given** an entry function that receives untrusted data and passes it, unmodified, as an
   argument to a same-file helper function that uses that argument in a dangerous operation,
   **When** the scanner analyzes that file, **Then** it reports a finding.
2. **Given** a same-file helper function that returns untrusted data unmodified, and an entry
   function that uses that helper's return value directly in a dangerous operation, **When** the
   scanner analyzes that file, **Then** it reports a finding.
3. **Given** an entry function that calls a same-file helper function, but no tainted data is ever
   passed into or returned from that helper, **When** the scanner analyzes that file, **Then** it
   reports no finding for that call.
4. **Given** an entry function that passes untrusted data to a same-file helper function, which
   forwards it unmodified to a second same-file helper function that performs a dangerous operation
   on it, **When** the scanner analyzes that file, **Then** it reports a finding whose path spans
   all three functions.

---

### User Story 2 - Don't flag flows a helper function already neutralizes (Priority: P2)

A security engineer wants the scanner to recognize when a same-file helper function fully
sanitizes untrusted data it receives, so that code which only ever uses that helper's sanitized
output is not flagged — the same false-positive discipline Phase 1 already applies within a single
function, now extended across a function boundary.

**Why this priority**: This is the direct interprocedural analog of Phase 1's User Story 1
(`001-single-function-taint`) and of the project's founding false-positive motivation
(BETTER_SCANNER.md §1.2) — a validation helper is exactly the kind of "check earlier in the code"
that pattern-based scanners, and an interprocedural analysis that ignores sanitization, both miss.
It's ranked below User Story 1 because it's a precision refinement of a capability User Story 1
must already provide; a scanner with no cross-function detection at all has nothing yet to be
over-precise about.

**Independent Test**: Run the scanner against a same-file pair of functions where a helper function
fully sanitizes the untrusted data it receives before returning it or using it, and confirm no
finding is reported for the caller's use of that helper.

**Acceptance Scenarios**:

1. **Given** a same-file helper function that fully sanitizes an untrusted argument before using it
   in what would otherwise be a dangerous operation, **When** the scanner analyzes that file,
   **Then** it reports no finding for that call.
2. **Given** a same-file helper function that fully sanitizes an untrusted argument before
   returning it, and an entry function that uses only that sanitized return value in a dangerous
   operation, **When** the scanner analyzes that file, **Then** it reports no finding.
3. **Given** a same-file helper function that sanitizes one of two parameters but not the other,
   and an entry function that passes untrusted data into the unsanitized parameter which the
   helper then uses in a dangerous operation, **When** the scanner analyzes that file, **Then** it
   reports a finding.

---

### User Story 3 - See the full path across function boundaries (Priority: P3)

A security engineer investigating a cross-function finding wants to see every step data took, in
true order, starting at the source in one function and ending at the sink in another, so they can
judge whether it's real without manually opening both functions and tracing the call by hand.

**Why this priority**: Continues Phase 1's User Story 3 explainability goal
(`001-single-function-taint`) and BETTER_SCANNER.md §3, but only has something new to show once
User Story 1 produces cross-function findings at all — it's a refinement of those findings, not an
independent detection capability.

**Independent Test**: Take a finding produced by User Story 1's first acceptance scenario and
confirm the report's path includes the step in the entry function where data entered, the call
into the helper, and the step in the helper where the dangerous operation occurred — in that order.

**Acceptance Scenarios**:

1. **Given** a finding whose source and sink are in different same-file functions, **When** the
   finding's path is inspected, **Then** it includes an ordered step for the source, the call site
   that crosses into the other function, and the sink — with no step omitted or out of order.
2. **Given** a finding entirely within one function (no cross-function flow), **When** the
   finding's path is inspected, **Then** it is unaffected by this feature and matches Phase 1's
   existing single-function path behavior.

---

### Edge Cases

- What happens when a same-file helper function calls itself, or two same-file functions call each
  other (direct or mutual recursion)? The scanner must not loop indefinitely or crash, and must
  still produce whatever findings are determinable from the non-recursive portion of the flow.
- What happens when the same helper function is called from multiple call sites, only some of
  which pass untrusted data? Each call site is judged on its own actual arguments — a finding at
  one call site must not cause every other call site of the same helper to be flagged.
- What happens when a call site invokes a function that isn't resolvable to a same-file definition?
  Whether it's a call to an imported/external function (e.g. a stdlib call) or an indirect call
  through a variable or callback, it keeps Phase 1's existing behavior completely unchanged (its
  conservative taint-preserving default, per FR-008) — neither is a coverage gap, since this
  phase's IR cannot structurally tell an indirect call apart from an external one, and treating
  either as a gap would fire on nearly every real function.
- What happens when a helper function is defined later in the file than the point where it's
  called? Analysis must not depend on textual call-before-definition order.
- What happens when a chain of helper calls is deep enough, or a file large enough, that computing
  a complete summary is impractical within the scanner's complexity bounds? The affected function
  must be reported as an explicit coverage gap (see FR-006), never a silent skip.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: System MUST detect a taint flow in which untrusted data is passed as an argument
  from a caller through a chain of one or more same-file helper functions, of any depth, and
  reaches a dangerous operation inside one of them.
- **FR-002**: System MUST detect a taint flow in which a same-file helper function (or a chain of
  such helpers, of any depth) returns untrusted data unmodified, and the caller uses that returned
  value in a dangerous operation.
- **FR-003**: System MUST recognize when a same-file helper function fully sanitizes untrusted
  data it receives — whether the data is then used internally or returned — so that callers relying
  only on the sanitized result are not flagged.
- **FR-004**: System MUST evaluate each call site of a helper function independently, using that
  call site's actual arguments, so that one tainted call site does not cause findings at other call
  sites of the same helper that pass only non-tainted data.
- **FR-005**: System MUST handle same-file functions that call each other, directly or mutually
  recursively, without failing to terminate or crashing the scan.
- **FR-006**: When the scanner cannot complete cross-function analysis for a same-file function or
  call chain within its complexity bounds, it MUST report an explicit, distinguishable coverage-gap
  finding for the affected function rather than silently omitting it from results.
- **FR-007**: A call whose target does not resolve to a same-file function definition — whether
  because it targets an external/imported/stdlib function, or because the scanner cannot determine
  the target at all (an indirect or dynamic call through a variable or callback, structurally
  indistinguishable from an external call with this phase's IR) — MUST continue to be handled
  exactly as Phase 1 already handles it today (FR-008), unchanged by this feature. Neither case is
  a coverage gap (FR-006) — routing either through the coverage-gap mechanism would fire on nearly
  every real function and would violate FR-008's no-regression guarantee.
- **FR-008**: Findings produced entirely within a single function MUST continue to match Phase 1's
  existing behavior (`001-single-function-taint`) unchanged by this feature.
- **FR-009**: Every finding whose source and sink are in different same-file functions MUST report
  an ordered, complete path spanning every function in the chain — the point data entered, each
  call that crosses a function boundary, and the sink — consistent with Phase 1's existing
  single-function path requirement and with the multi-hop chains of any depth this feature detects
  (see Clarifications).
- **FR-010**: Re-analyzing a file in which no function's source changed, and none of whose callees'
  summaries changed, MUST reuse previously computed results rather than recomputing them from
  scratch.

### Key Entities

- **Function Summary**: A per-function, reusable record of how that function propagates taint —
  for each parameter, whether untrusted data reaching it can reach an internal dangerous operation
  (and which weakness class), and whether untrusted data reaching any parameter can reach the
  function's return value. Computed once per function and composed transitively at each call
  site — including across chains of same-file calls of any depth — rather than re-derived per
  caller.
- **Call Site**: The point in a caller where a same-file function is invoked, linking the caller's
  actual arguments to the callee's function summary so taint can be composed across the boundary.
- **Coverage-Gap Finding**: A distinct result type reported when the scanner cannot complete
  analysis for a function or call chain within its complexity bounds — visible to the engineer as
  an explicit gap, never indistinguishable from "no vulnerability found."

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: On an evaluation corpus of paired vulnerable/safe same-file, multi-function samples —
  including both direct caller/callee pairs and chains of three or more functions (extending Phase
  1's paired-sample evaluation approach) — the scanner reports a finding for every vulnerable
  sample where the source and sink are split across one or more helper function calls.
- **SC-002**: On that same corpus, the scanner reports zero findings for safe samples where a
  helper function fully sanitizes the data before it would otherwise reach a dangerous operation —
  matching Phase 1's zero-false-positive discipline on validated code, now extended across a
  function boundary.
- **SC-003**: A security engineer reviewing a cross-function finding can identify the complete
  source-to-sink path — including every call that crosses between functions — by reading the
  report alone, without opening the source file to manually trace the calls.
- **SC-004**: Re-scanning a file with no source changes since the prior run does not require
  redoing the analysis work already completed on that run — scan cost tracks the size of what
  changed, not the size of the whole file or codebase.
- **SC-005**: When any function's cross-function analysis cannot be completed within the scanner's
  complexity bounds, the engineer sees an explicit indication of which function was affected,
  distinguishable from both a vulnerability finding and a clean result.

## Assumptions

- This feature stays within one file's existing per-file semantic IR (constitution Principle I,
  already built for Phase 1) — no new language frontend or IR capability is required, only analysis
  composed across the functions already parsed within that IR.
- "Same-file" scope is a deliberate boundary, not an oversight: calls to functions defined in other
  files or external modules are explicitly deferred to later roadmap phases
  (BETTER_SCANNER.md §5.7, Phase 3 "cross-file" and Phase 4 "cross-module") and are handled here
  by leaving Phase 1's existing behavior for such calls completely unchanged (FR-007, FR-008) —
  not by routing them through the coverage-gap mechanism.
- The specific complexity bound (e.g., a call-depth or work-budget limit) that triggers a
  coverage-gap finding is an implementation decision for planning, not fixed by this spec — only
  the requirement that such a bound exists and produces an explicit, reported gap (FR-006) is
  in scope here.
- This feature targets the same language frontend and the same set of CWE rule classes Phase 1
  already established (`001-single-function-taint`); no new language or rule class is added.
- Indirect or dynamic calls (through a variable, callback, or reflection-style mechanism) are
  structurally indistinguishable from an external call with this phase's IR, so they are treated
  the same as any other call that doesn't resolve to a same-file function — Phase 1's unchanged
  default (FR-007) — rather than being specially resolved or routed through the coverage-gap
  mechanism.

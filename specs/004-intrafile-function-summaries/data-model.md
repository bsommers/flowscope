# Data Model: Intra-File Interprocedural Taint via Function Summaries

**Feature**: `specs/004-intrafile-function-summaries/spec.md`
**Date**: 2026-09-04

Entities below correspond to the spec's Key Entities section, expanded with the fields and
relationships needed to satisfy the functional requirements, plus the extensions to Phase 1's
entities (`specs/001-single-function-taint/data-model.md`) that cross-function analysis requires.
This is a conceptual model — it does not prescribe Rust struct layouts, only the data each entity
must carry. Phase 1's `DetectionRule`, `ScanRun`, and `ScanError` are unchanged and not repeated
here.

## FunctionSummary

A per-function, per-in-scope-CWE, reusable record of how that function propagates taint —
computed once per (function, CWE) pair via the SCC/fixed-point composition (research.md #3) and
composed at every call site rather than re-derived per caller.

| Field | Description |
|---|---|
| `function_name` | The same-file function this summary describes. |
| `cwe_id` | The in-scope CWE this summary's facts are relative to (research.md #1 — sanitization is CWE-specific, so a summary is not CWE-agnostic). |
| `param_reaches_sink` | Per parameter: whether taint on *only that parameter* (others untainted) reaches a dangerous operation somewhere in this function's body or transitively through a same-file callee it invokes. |
| `param_reaches_return` | Per parameter: whether taint on *only that parameter* reaches this function's return value, directly or transitively through a same-file callee. |
| `sink_path_template` / `return_path_template` | For each `true` fact above, the ordered path (reusing `src/ir/dfg.rs`'s existing path machinery) from that parameter to the sink/return, with each step tagged by which function it occurred in (research.md #5) — spliced into a caller's `Finding.code_flow` at composition time, not recomputed per call site. |
| `cache_key` | The content-hash key (research.md #6) this summary was computed under — a hash of the function's own source span plus the `cache_key`s of every same-file function it calls. |

**Relationships**: A `FunctionSummary` may reference the `sink_path_template`/`return_path_template`
of same-file callee `FunctionSummary`s it composed. A `Finding` whose source and sink cross a
function boundary is produced by composing a caller's own analysis with a callee's
`FunctionSummary` at the relevant `CallSite` (below).

**Validation rules**: A `FunctionSummary` MUST exist (from cache or fresh computation) for every
same-file function before any caller's call sites into it are evaluated — enforced by the
bottom-up SCC/condensation processing order (research.md #3), never by re-entrant/lazy computation
that could observe a partially-computed summary. Facts are monotonic within an SCC's fixed-point
iteration (`false → true` only, never retracted) — enforced by construction, not checked after the
fact.

## CallSite

The point in a caller where a same-file function is invoked, linking the caller's actual arguments
to the callee's `FunctionSummary` so taint can be composed across the boundary.

| Field | Description |
|---|---|
| `caller_function` / `callee_function` | The two same-file functions this call connects. |
| `line` | The call's source line — becomes the "crossing" step in a composed `Finding.code_flow` (FR-009). |
| `argument_taint` | Per positional argument at this specific call, whether it is tainted in the caller's own current analysis state (research.md #4's provenance tracking) — evaluated independently per call site (FR-004), never inherited from another call site of the same callee. |

**Relationships**: composes a caller's local taint state with a callee's `FunctionSummary` to
determine whether *this specific call* propagates taint to a sink (directly in the callee, or
transitively through further same-file calls the callee itself makes).

**Validation rules**: A `CallSite` whose target does not resolve, by name, to a same-file function
definition is not a `CallSite` at all for this feature's purposes — it falls through to Phase 1's
existing conservative-default handling, unchanged (research.md #1-2). Two `CallSite`s invoking the
same callee with different argument taint MUST be evaluated independently (FR-004) — no shared
mutable state between them beyond the callee's already-computed, read-only `FunctionSummary`.

## Coverage-Gap Finding

A distinct result type reported when the scanner cannot complete summary computation for a
function within its complexity bounds (FR-006) — a defensive resource-budget safety valve
(research.md #3), not (in this phase's scope) a routine occurrence.

| Field | Description |
|---|---|
| `function` | The function whose summary computation did not complete. |
| `file` | The file it's in. |
| `reason` | Human-readable explanation (e.g., "same-file call-graph work budget exceeded"). |

**Relationships**: belongs to exactly one `ScanRun` (extends Phase 1's `ScanRun` with a new
`coverage_gaps: Vec<CoverageGapFinding>` field, alongside its existing `findings`/`errors`).
Represented in SARIF output as a `toolExecutionNotification`, distinct from both a `result`
(vulnerability finding) and Phase 1's existing per-file parse-error notification (research.md #7;
`contracts/coverage-gap-output.md`).

**Validation rules**: A function with a `CoverageGapFinding` MUST NOT also carry a cross-function
`Finding` that depended on its incomplete summary (that summary doesn't exist to compose from) —
its own already-complete standalone, single-function findings (Phase 1 behavior, FR-008) are
unaffected and still reported.

## Extensions to Phase 1 entities

- **`Finding.code_flow` / `CodeFlowStep`** (`001-single-function-taint/data-model.md`): each
  `CodeFlowStep` gains a `function` field identifying which function that step occurred in.
  Single-function findings (Phase 1, unaffected by this feature) simply have every step carry the
  same function name — a non-breaking, additive field (existing consumers reading `line`/`message`
  are unaffected; it's embedded into the existing per-location `message.text` field
  `contracts/cli-interface.md`'s SARIF shape already carries, not a new SARIF structure).
- **`ScanRun`**: gains `coverage_gaps: Vec<CoverageGapFinding>`, alongside existing
  `findings`/`errors`.

## Out of scope for this data model

- Cross-file/cross-module symbol resolution (a naming environment) — Phase 3/4's mechanism
  (BETTER_SCANNER.md §5.4), not needed while `CallSite` resolution stays same-file only (spec
  Assumptions).
- Any representation of indirect/dynamic call targets (calls through a variable or callback) —
  structurally indistinguishable from an unresolved external call with the current IR
  (research.md #2); deferred, not modeled here.
- Persisted `ScanRun` history beyond the `FunctionSummary` cache itself — the cache stores
  summaries, not past findings or past `ScanRun`s (`contracts/summary-cache-schema.md`).

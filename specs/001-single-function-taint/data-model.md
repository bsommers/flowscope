# Data Model: Single-Function Taint Detection

**Feature**: `specs/001-single-function-taint/spec.md`
**Date**: 2026-09-03

Entities below correspond to the spec's Key Entities section, expanded with the fields and
relationships needed to satisfy the functional requirements. This is a conceptual model — it
does not prescribe Rust struct layouts, only the data each entity must carry.

## DetectionRule

A declarative, hand-authored definition of one piece of taint-model knowledge. Rules are content
loaded at scan start, never inferred at runtime (constitution Principle III; spec Assumptions).

| Field | Description |
|---|---|
| `cwe_id` | The CWE identifier this rule is relevant to (e.g., `CWE-078`). Doubles as the eventual SARIF `ruleId` (FR-004). One CWE may have multiple rules (a source, a sanitizer, and a sink each need their own rule entry). |
| `kind` | One of `Source`, `Propagator`, `Sanitizer`, `Sink` (BETTER_SCANNER.md §5.2). |
| `pattern` | A structural match against the parsed AST/IR (e.g., "a call to `os.system`", "a call to any function named `escape` or `quote`"). Not a raw text/regex pattern — must match against IR node shape, per Principle I. |
| `description` | Human-readable explanation, surfaced in a finding's message and traceable to the CWE description that justified it (constitution Principle IV — no rule added without cited real-world justification). |

**Relationships**: A `Finding` references the `Sink`-kind rule that fired and, transitively via
the code flow, every `Source`/`Propagator`/`Sanitizer`-kind rule that matched along the path.

**Validation rules**: Every rule MUST declare exactly one `cwe_id` from the Phase 1 scope
(research.md §2's 9-CWE list; FR-012). A rule's `kind` MUST be one of the four enumerated values —
no open-ended/custom kind, since the taint engine's state machine (source → tainted →
sanitized/reaches-sink) is closed over exactly these four (Principle III: compile-time-exhaustive
handling requires a closed set).

## Finding

A single reported issue produced by one complete, unsanitized source-to-sink path.

| Field | Description |
|---|---|
| `cwe_id` | The CWE identifier (FR-004), copied from the sink rule that fired. |
| `message` | Human-readable description of what was found. |
| `file` | The file the finding occurred in. |
| `function` | The function the finding occurred in (Phase 1 scope is intraprocedural only; FR-011). |
| `code_flow` | The complete, ordered sequence of locations from source through every intermediate propagating step to the sink (FR-006). Each entry carries a location and which rule (source/propagator/sanitizer-bypassed/sink) it corresponds to. |
| `level` | Severity/result level, per SARIF's `result.level` vocabulary (`error`/`warning`/`note`). |

**Relationships**: belongs to exactly one `ScanRun`. References one `Sink`-kind `DetectionRule`
(via `cwe_id`) and, through `code_flow`, the `Source`/`Propagator` rules that produced the path.

**Validation rules**: `code_flow` MUST contain at least two entries (the source and the sink; FR-006
requires the *complete* path, not just an endpoint). A `Finding` MUST NOT exist for a path that a
`Sanitizer`-kind rule match interrupts (FR-002) — enforced by the taint engine's propagation logic,
not by post-hoc filtering.

## ScanRun

One invocation of the scanner over a requested set of files or directories (FR-009).

| Field | Description |
|---|---|
| `inputs` | The file/directory paths requested for this run. |
| `findings` | Zero or more `Finding` records produced across all successfully-parsed input files. |
| `errors` | Zero or more `ScanError` records, one per file that could not be parsed (FR-008). |
| `tool_version` | The semver version of the taintscope binary that produced this run (research.md §7), carried into the SARIF `tool.driver.version` field. |

**Relationships**: has many `Finding`s and many `ScanError`s.

**Validation rules**: A `ScanRun` covering N requested files where M fail to parse MUST still
report findings for the N-M parseable files (FR-008, SC-005) — a `ScanRun` is never all-or-nothing.
Two `ScanRun`s over byte-identical inputs MUST produce byte-identical `findings` (FR-007, SC-003).

## ScanError

A single file-level failure that did not abort the overall `ScanRun`.

| Field | Description |
|---|---|
| `file` | The file that could not be analyzed. |
| `reason` | Why (e.g., a parse error, with the parser's error detail). |

**Relationships**: belongs to exactly one `ScanRun`.

## Out of scope for this data model

- Any notion of a function *summary* (pre/post taint specification) — that's Principle V /
  Phase 2's interprocedural mechanism, not needed until data flows are tracked across function
  boundaries. Phase 1's `Finding.function` field is purely descriptive metadata, not a summary
  input.
- Any notion of a naming environment / cross-file symbol table — Phase 3's mechanism
  (BETTER_SCANNER.md §5.4), not needed while analysis stays intraprocedural.
- Persistent storage of `ScanRun` history — the spec's Assumptions state Storage is N/A for this
  feature; each run's output is the SARIF document itself, not a stored record.

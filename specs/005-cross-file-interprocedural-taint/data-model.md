# Data Model: Cross-File Interprocedural Taint via a Naming Environment

**Feature**: `specs/005-cross-file-interprocedural-taint/spec.md`
**Date**: 2026-09-04

Entities below correspond to the spec's Key Entities section, expanded with the fields and
relationships needed to satisfy the functional requirements, plus the extensions to Phase 2's
entities (`specs/004-intrafile-function-summaries/data-model.md`) cross-file composition
requires. This is a conceptual model — it does not prescribe Rust struct layouts, only the data
each entity must carry. Phase 1/2's `DetectionRule`, `ScanRun`, `ScanError`, and the shape of
`FunctionSummary`/`CoverageGapFinding` themselves are otherwise unchanged and not repeated here.

## ImportIr

A parsed `import` or `from ... import ...` statement (research.md #2) — new IR data this phase
introduces; entirely unparsed before it (fell into the unrecognized-top-level-statement gap).

| Field | Description |
|---|---|
| `local_name` | The name usable in this file's own code after the import — the alias if `as` was used, otherwise the imported name itself (`from x import y` → `y`; `import x as y` → `y`). |
| `module_path` | The dotted module path components (`from pkg.utils import helper` → `["pkg", "utils"]`). |
| `relative_level` | `0` for an absolute import; `1`/`2`/... for a leading-dot relative import (`from . import x` → `1`, `from .. import x` → `2`), resolved relative to the importing file's own directory (research.md #3), not the scan root. |
| `original_name` | For `from module import name [as alias]`: the real name (`name`) defined in the target module — what the naming environment actually looks up, distinct from `local_name` when aliased. `None` for a plain `import module [as alias]`, where the import binds the whole module, not one name. |
| `is_wildcard` | `true` for `from module import *` — always resolves to "unresolved" (research.md #2); its bound names aren't statically enumerable without evaluating the target module. |
| `line` | Source line of the import statement. |

**Relationships**: consumed by the `Naming Environment` (below) to produce resolved-or-unresolved
facts; never consulted directly by the taint engine.

## Naming Environment

Built once per scan invocation, after every requested file has been parsed (research.md #5) — a
resolved mapping from an imported local name, in a specific importing file, to the specific
scanned file (and, for a `from`-import, the specific function) it refers to, or to "unresolved."

| Field | Description |
|---|---|
| `resolutions` | Per (importing file, local name): either `Resolved { target_file, target_name: Option<String> }` (target_name absent for a module-level `import module` binding — see `CallSite` below for how a subsequent attribute access resolves the function) or `Unresolved` (FR-008: the import's target isn't among the scanned files, or its module path matched more than one scanned file with no way to disambiguate confidently — FR-004). |

**Relationships**: every `Cross-File Call Site` is resolved by looking up the call's target name
against the importing file's entries here first; a miss (the name isn't an imported name at all)
falls through to Phase 2's existing same-file resolution, and a miss there falls through to Phase
2's existing conservative default for a plain unresolved name — three tiers, not two, but no
change to what happens at the innermost, already-existing tier.

**Validation rules**: resolution MUST be computed before any function's summary computation begins
(research.md #5's two-pass structure) — a summary computation step MUST NOT itself attempt to
resolve an import lazily, since that would make cross-file resolution order-dependent and put
constitution Principle III's determinism guarantee at risk.

## Extensions to Phase 2 entities

- **`FunctionSummary` / `SummaryTable` key** (`004-intrafile-function-summaries/data-model.md`):
  the table's key gains the defining file — `(file, function_name, cwe_id)` instead of
  `(function_name, cwe_id)` (research.md #4). `FunctionSummary.function_name` is unchanged in
  meaning; a new implicit `file` association (already carried by the table key) is what
  distinguishes two different files' same-named functions.
- **`Call Site`** (Phase 2's data model): a call site's callee resolution now goes through the
  `Naming Environment` first when the call's target name matches an import in the calling file;
  otherwise unchanged (Phase 2's same-file-by-name resolution, then the existing conservative
  default). A cross-file call site's "crossing" step (research.md #5 in Phase 2) is unchanged in
  mechanism — it's still a single materialized step spliced with the callee's own stored path —
  only now the callee's stored path can itself span a different file.
- **`CodeFlowStep`** (Phase 1/2's data model, already carrying `line`/`message`/`function`): gains
  a `file` field identifying which file that step occurred in. A step's `function` field alone is
  no longer sufficient to disambiguate two different files' same-named functions in a path that
  crosses both. Single-file findings (Phase 1/2, unaffected by this feature) simply have every
  step carry the same file — additive, matching how Phase 2 itself added `function` without
  breaking Phase 1 consumers.
- **`CoverageGapFinding`**: already carries a `file` field (Phase 2) — no structural change. Its
  scope now also covers a function whose *cross-file* call-chain composition couldn't complete
  within complexity bounds, not only a same-file one (research.md #6).

## Out of scope for this data model

- Resolving an import against Python's real module search path (`sys.path`, installed packages,
  virtual environments) — Phase 4's scope (BETTER_SCANNER.md §5.7's "cross-Python-package"),
  explicitly not this phase's (spec Assumptions).
- Any representation of wildcard-import bound names, or of dynamic import mechanisms
  (`importlib.import_module`, `__import__`) — both always resolve to "unresolved" this phase
  (research.md #2), matching how Phase 2 treats indirect/dynamic calls it can't structurally
  resolve.
- Persisted `Naming Environment` state across scans — it's rebuilt fresh each invocation from that
  invocation's own input file set (unlike `FunctionSummary`, which *is* persisted per Phase 2's
  cache); a different set of files scanned together naturally produces a different resolution.

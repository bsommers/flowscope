# Contract Addendum: Multi-Root Naming Environment Resolution

Extends `specs/005-cross-file-interprocedural-taint/contracts/naming-environment-resolution.md`
(read that first — every rule not restated here is unchanged). This addendum is the exact,
testable rule set FR-004/FR-005/FR-006 are checked against.

## Inputs (extended)

- **Every requested top-level path becomes its own Package Root** (research.md #1) — not
  collapsed into one shared common-ancestor scan root the way Phase 3's `compute_scan_root` did.
  A single-path invocation has exactly one Package Root (Phase 3's own case, unchanged).
- The same per-file `ImportIr` set as Phase 3 (`data-model.md`) — no new IR fields.

## Rule 1 (replaces Phase 3's rule 1) — Absolute import, tried against every root

The module path's components are joined with `/` and matched against **every** Package Root in
turn — `<root>/<path>.py` and `<root>/<path>/__init__.py` for every root, not just one. All
matches across all roots are collected into one candidate set before the ambiguity check (Rule 4
below) is applied.

## Rule 2 (replaces Phase 3's rule 2) — Relative import, via an equivalent absolute path

1. Compute the importing file's own **root-relative dotted package path**: find the importing
   file's owning Package Root (the longest known root that is a path-prefix of the file, research.md
   #4); take the file's path relative to that root; drop the `.py` extension; replace `/` with
   `.`; if the file is **not** itself named `__init__.py`, drop its own last dotted segment (this
   is the file's `__package__`, matching Python's own semantics — an ordinary module's package is
   its containing directory's dotted path, while a package's own `__init__.py` *is* that
   directory's dotted path).
2. Apply the import's `relative_level`: level `1` uses `__package__` unchanged; each additional
   level drops one more trailing segment from it. Append the import's own `module_path` segments
   (if any) to what remains.
3. The result is an absolute dotted path. Resolve it exactly as Rule 1 above — tried against
   every Package Root, same ambiguity check.

This computation is **provably identical** to Phase 3's physical-directory-walk algorithm whenever
there is exactly one Package Root (verified directly against
`src/engine/naming.rs`'s existing `relative_import_resolves_against_importing_files_own_directory`
test case in research.md #3) — FR-014/SC-006's single-package regression guarantee is a direct
consequence of this equivalence, not a separately-maintained code path.

## Rule 3 (extends Phase 3's rule 4) — `from`-import name resolution follows re-exports

Once Rule 1/2 resolves a target file, and the import names a specific `original_name`:

1. If the target file directly defines a top-level function named `original_name`, resolve to it
   (Phase 3's existing behavior, unchanged).
2. Otherwise, if the target file's **own** `imports` contains an `ImportIr` whose `local_name`
   equals `original_name`, recursively apply Rules 1-3 to *that* import, treating the target file
   as the new "importing file" — following the re-export chain.
3. Recursion stops, resolving `Unresolved`, when: a fixed depth bound is reached (an
   implementation detail, not fixed by this contract), a cycle is detected (the same file/name
   pair is revisited), or neither (1) nor (2) applies at any point in the chain.

## Rule 4 (generalizes Phase 3's ambiguity rule, FR-004/FR-006) — never guessed, now across roots

An import resolves `Unresolved` when:

- Zero candidates match across **every** Package Root (Rule 1/2), or
- **More than one** candidate matches — whether in the same root (Phase 3's existing case) or
  spread across **different** roots (new in this phase) — resolution MUST NOT prefer one root or
  file over another.
- Rule 3's re-export chain hits its depth bound or a cycle without reaching a direct definition.
- The import is a wildcard (Phase 3's rule 5, unchanged).

Every `Unresolved` case above is handled exactly like Phase 3's existing unresolved-call fallback —
never a coverage gap on its own (FR-010).

## Determinism (constitution Principle III, unchanged)

Given the same set of input files and the same requested top-level paths (hence the same set of
Package Roots), resolution — including the new multi-root search and re-export-chain following —
MUST produce identical results across repeated runs. Root evaluation order MUST NOT affect the
result: since Rule 4 treats a multi-root match as ambiguous regardless of which root was "tried
first," no ordering dependency can leak into a resolved outcome.

# Phase 1 Data Model: Cross-Module Interprocedural Taint

Entities this feature adds or extends. Everything not listed here is unchanged from Phase 3
(`005-cross-file-interprocedural-taint/data-model.md`) — in particular, `ImportIr` and
`SourceFile` (`src/ir/mod.rs`) gain **no new fields**; Phase 4 is entirely a change to how the
Naming Environment is *built and queried*, not to the shared IR itself (research.md #4).

## Package Root (new)

One of the top-level paths the user passed to `flowscope scan` (research.md #1) — the base
directory absolute imports and computed-absolute relative imports are resolved against for files
belonging to it.

| Field | Meaning |
|---|---|
| `path` | The exact top-level path as given on the command line (or its parent, for a single bare file — mirrors Phase 3's existing single-path fallback in `compute_scan_root`). |

A scan with one requested path has exactly one Package Root — the case that must remain
byte-identical to Phase 3's own behavior (FR-014, SC-006). A scan with N requested top-level paths
has N Package Roots, evaluated as equals; none is preferred over another during resolution
(research.md #2).

## Naming Environment (extended)

Phase 3's per-scan mapping from `(importing file, local name)` to a `Resolution`
(`005-cross-file-interprocedural-taint/data-model.md`), now built from **every known Package
Root**, not one shared scan root.

| Change from Phase 3 | Detail |
|---|---|
| Absolute-import resolution | Tries every Package Root as a candidate base (research.md #2), not one shared common-ancestor root. |
| Relative-import resolution | Computed via the importing file's own root-relative dotted package path, truncated per the import's level, then resolved as an equivalent absolute dotted path using the same multi-root search (research.md #3) — no longer a pure physical-directory walk. |
| `from`-import name resolution | When the resolved file doesn't directly define the imported name, follows that file's own re-export of the same name (`ImportIr.local_name` match) recursively, up to a fixed depth bound, before falling back to `Unresolved` (research.md #5). |

`Resolution`'s two variants (`Resolved { target_file, target_name }`, `Unresolved`) are otherwise
unchanged — a caller (`resolve_call_target`, `engine::summary`'s call-graph construction) sees no
difference in shape from Phase 3, only a wider set of inputs that can now resolve.

## Cross-Package Call Site

The point in one workspace package where a function defined in another workspace package is
invoked — the package-crossing analog of Phase 3's Cross-File Call Site
(`005.../data-model.md`), linking the caller's actual arguments to the callee's `FunctionSummary`
exactly as Phase 3 already does across a file boundary, now also across a Package Root boundary.
No new fields beyond Phase 3's own Cross-File Call Site — the distinction is purely in *how far*
the Naming Environment's resolution reaches, not in the call site's own shape.

## CodeFlowStep (extended)

Phase 3's per-step path entry (`data-model.md`'s `CodeFlowStep`, already carrying `file` and
`function`) gains one additional field:

| Field | Meaning |
|---|---|
| `package` | The owning Package Root's own given path for this step (research.md #4, #6) — computed, not stored on the IR; derived the same way for every step at output time. |

A finding whose steps all share one Package Root (every Phase 1-3 finding, and any Phase 4 finding
that happens not to cross a root) reports the same `package` value for every step — this is what
keeps FR-011/SC-006's single-package regression guarantee observable in the output shape itself,
not just in the underlying resolution logic.

## Coverage-Gap Finding

Unchanged in kind from Phase 2/3 — its scope now also covers cross-package call chains that
cannot be completed within complexity bounds, not only same-file or same-directory ones. A
re-export chain exceeding its recursion bound (research.md #5) is explicitly **not** a
Coverage-Gap Finding — like any other unresolved import, it falls through to the existing
unresolved-call default (FR-010), never a coverage gap on its own.

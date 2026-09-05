# Contract: Naming Environment Import Resolution

**Feature**: `specs/005-cross-file-interprocedural-taint/spec.md`

The exact, testable rules for resolving an `import` against the current scan's own input files
(research.md #3; `data-model.md`'s `Naming Environment`). This is the contract FR-004's "MUST NOT
guess when ambiguous" requirement is checked against.

## Inputs

- The set of files successfully parsed in this scan invocation (`ScanRun`'s inputs minus any
  `ScanError`-producing files), each with its own path relative to the scan root (the common
  ancestor directory of every requested path, or the single file's own directory if only one file
  was requested).
- Every `ImportIr` (`data-model.md`) parsed from each of those files.

## Resolution rules

1. **Absolute import** (`relative_level == 0`): the module path's components are joined with `/`
   and matched against scanned files' own paths relative to the scan root, trying both
   `<path>.py` and `<path>/__init__.py` (the latter for a package-style import naming a directory,
   not a single module file). `from utils import helper` with module path `["utils"]` matches a
   scanned `utils.py`. `from pkg.utils import helper` with module path `["pkg", "utils"]` matches
   a scanned `pkg/utils.py`.
2. **Relative import** (`relative_level >= 1`): resolved against the *importing file's own
   directory*, not the scan root — `relative_level == 1` (`from . import x` / `from .mod import
   x`) means "this file's own directory"; each additional level walks up one parent directory
   first, matching Python's own relative-import semantics.
3. **Module-level import** (`import module [as alias]`, no `original_name`): resolves to a file
   only (`target_name` absent in the `Resolved` case) — a subsequent `alias.func(...)` call
   resolves `func` by looking it up among that file's own top-level functions once the alias
   itself resolves.
4. **`from`-import** (`original_name` present): resolves to a specific function within the
   resolved file — `original_name` must match one of that file's top-level function names, or the
   import resolves `Unresolved` for that name specifically (the module file itself might resolve,
   but the particular name it's asked to import doesn't exist there).
5. **Wildcard** (`from module import *`): always `Unresolved`, regardless of whether `module`
   itself resolves to a scanned file (`data-model.md`).

## Unresolved cases (FR-004, FR-008) — never guessed

An import resolves to `Unresolved` when any of the following hold, and is then handled exactly
like Phase 2's existing unresolved-call fallback (the scanner's prior, already-shipped behavior
for that call — never a coverage gap on its own):

- The module path doesn't match any scanned file by rule 1 or 2 above (a standard-library import,
  a third-party/installed package, or simply a file not included in this invocation).
- The module path matches **more than one** scanned file (e.g., two differently-rooted scan
  inputs both happen to contain a `utils.py` satisfying the same relative import) — resolution
  MUST NOT pick one arbitrarily.
- A `from`-import's `original_name` isn't defined as a top-level function in the file its module
  path did resolve to.
- The import is a wildcard (rule 5).

## Determinism (constitution Principle III)

Given the same set of input files (same paths, same content), naming-environment resolution MUST
produce identical results across repeated runs — every rule above is a pure function of the
parsed inputs, with no dependency on filesystem iteration order, wall-clock time, or any state
external to the scan's own requested inputs.

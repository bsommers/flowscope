# Phase 0 Research: Cross-File Interprocedural Taint via a Naming Environment

**Feature**: `specs/005-cross-file-interprocedural-taint/spec.md`
**Date**: 2026-09-04

This document resolves the design decisions this feature needs before Phase 1 design, grounded
directly in the current codebase (`src/ir/parser.rs`, `src/engine/summary.rs`, `src/cli/mod.rs`),
not assumed.

## 1. What actually has to change vs. what Phase 2 already provides

Grounding in the current code: `src/ir/parser.rs`'s `parse_file` only looks at top-level
`function_definition`/`decorated_definition` nodes — an `import` statement is silently skipped
entirely (never even reaching `Stmt::Other`, which is only produced for statements *inside* a
function body). `src/engine/summary.rs`'s `SummaryTable` is keyed by `(function_name, cwe_id)`
only, and `src/cli/mod.rs` parses and analyzes each file completely independently, one at a time,
in its own loop iteration.

Unlike Phase 2 (`004-intrafile-function-summaries`), which needed zero IR changes, this phase
needs three real, new pieces of engineering, not just a bigger version of the same composition:

1. **Parse `import` statements** — genuinely new IR capability (§2).
2. **A naming environment** resolving an imported name to the specific scanned file/function it
   refers to (§3) — the mechanism BETTER_SCANNER.md §5.4 names directly, quoting Semgrep's own
   framing ("a mapping that tells us the function `foo` called in file1 is the same `foo` defined
   in file2").
3. **Re-key summaries by file, not just function name** (§4) — Phase 2's composition never had to
   worry about two different files each defining a function called `helper`; this phase does.

Phase 2's actual composition algorithm (SCC/fixed-point over a call graph, per-parameter
provenance, path splicing via `Dfg`'s `spliced` field) is reused unchanged in shape — only the
graph it runs over grows from "one file's functions" to "every function across every scanned
file," and every lookup that was keyed by bare function name is now keyed by (file, function name)
instead.

## 2. Parsing `import` statements

- **Decision**: extend `SourceFile` with `pub imports: Vec<ImportIr>` (`data-model.md`), parsed
  from `tree-sitter-python`'s `import_statement` and `import_from_statement` top-level nodes
  (siblings of `function_definition` in `parse_file`'s existing top-level loop) — `import
  module [as alias]` and `from module import name [as alias]`, including the leading-dot form for
  relative imports (`from . import x`, `from .pkg import x`). A `from module import *` (wildcard)
  is recorded but resolves to "unresolved" (§3) — Phase 1's corpus-grounding discipline (research.md
  #2 in `001-single-function-taint`) applies here too: don't build precise handling for a shape not
  observed as a real need, and a wildcard import's exact bound names aren't statically enumerable
  without evaluating the target module, which is out of scope.
- **Rationale**: this is the only way the naming environment (§3) has anything to resolve from —
  without parsing imports, "which file defines the `helper` this file calls" is unanswerable.
- **Alternatives considered**: inferring cross-file calls by name-matching alone (if a called name
  matches exactly one function defined anywhere else in the scan, assume that's the target) —
  rejected: unsound (two unrelated files could coincidentally define a same-named function with no
  import connecting them at all), and directly contradicts FR-004's "must not guess" requirement.

## 3. Naming environment: resolving an import to a scanned file

- **Decision**: build one naming environment per scan invocation, after every requested file has
  been parsed (not per-file, since resolution needs to see the whole scanned set): for each
  `ImportIr`, attempt to match its module path against the *scanned files'* own paths, relative to
  the common scan root — `from utils import helper` resolves to a scanned `utils.py`; `from
  pkg.utils import helper` resolves to a scanned `pkg/utils.py`; a leading-dot relative import
  resolves relative to the *importing file's own directory* (one dot = same directory, two dots =
  parent, matching Python's own relative-import semantics) rather than the scan root. A `import
  module [as alias]` binds the alias to the *module* (the resolved file itself), not a single
  function — a later `alias.func(...)` call (an existing `CallTarget::Dotted` shape) resolves by
  looking up `func` in that module's file once the alias itself resolves.
- **Ambiguity rule** (FR-004): if a module path matches more than one scanned file (e.g., two
  differently-rooted scan inputs both happen to contain a `utils.py` at a path satisfying the same
  import), or doesn't match any scanned file at all, the import resolves to "unresolved" — handled
  identically to Phase 2's existing unresolved-call fallback (FR-008), never guessed.
- **Rationale**: this directly implements the spec's Assumptions ("same-package/module" = resolved
  only among the current scan's own input files, not Python's real module search path) and
  BETTER_SCANNER.md §5.4's naming-environment description, without requiring this static analyzer
  to understand `sys.path`, virtual environments, or installed-package layouts — those remain
  correctly out of scope, reserved for Phase 4's "cross-Python-package" resolution
  (BETTER_SCANNER.md §5.7).
- **Alternatives considered**: resolving imports against the real Python import system (actually
  invoking `importlib` or replicating its search algorithm against `sys.path`) — rejected as
  significant, unjustified complexity for this phase: it would pull in dependency-installation
  state as an input to a supposedly deterministic, hermetic static analysis (risking constitution
  Principle III), and is explicitly the harder problem Phase 4 exists to solve for, not this phase.

## 4. Re-keying summaries and the call graph by file

- **Decision**: `SummaryTable`'s key becomes `(file_path: PathBuf, function_name: String, cwe_id:
  String)` (was `(function_name, cwe_id)`); `FunctionIndex` becomes keyed by `(file_path,
  function_name)`. The same-file call graph Phase 2 built per file (`engine::summary::sccs`)
  becomes one call graph spanning every scanned file, with edges added both for same-file calls
  (as before, now file-qualified) and for cross-file calls resolved through the naming environment
  (§3). The SCC/fixed-point driver (`compute_summaries`) is otherwise unchanged in shape — it
  still runs global rounds to a fixed point (research.md #3 in `004-intrafile-function-summaries`),
  just over a larger, multi-file graph.
- **Rationale**: without file-qualification, two unrelated files each defining a function named
  `helper` would silently collide in the summary table and call graph — a correctness bug, not a
  performance concern. File-qualifying every key is the direct, minimal fix.
- **Consequence for the persisted cache — a real gap this phase must close**: Phase 2's actual
  cache-key computation (`engine::cache::compute_key`) hashes the function's own parsed shape
  (`format!("{func:?}")`) plus `cwe_id` plus its callees' cache keys — it does **not** hash the
  function's file path at all, because Phase 2 never needed to (summaries were always computed and
  cached one file at a time). Left as-is, two *different* files that happen to define a
  byte-for-byte structurally identical function (same name, same body, same callee keys) would
  produce the *same* cache key. The underlying boolean facts would still be correct either way
  (identical AST plus identical callee keys really does mean identical facts, by construction) —
  but the cached entry's *stored path templates* embed each step's originating `file`/`function`
  (`data-model.md`'s `CodeFlowStep` extension), and reusing one physical function's cached
  templates to answer for a different one would silently mislabel those steps, corrupting SC-003's
  explainability guarantee even though detection itself stayed sound. Fix: `compute_key` MUST also
  hash the function's own file path as an explicit input, alongside its existing inputs
  (`contracts/summary-cache-schema.md`'s Phase 3 addendum).
- **Alternatives considered**: keeping summaries keyed by bare function name and only
  disambiguating at call sites — rejected: a `SummaryTable` shared across files but keyed only by
  name cannot represent two different functions that happen to share a name without one
  overwriting the other during computation; correctness requires the key itself to include file
  identity. Leaving the cache key exactly as Phase 2 defined it (content-only, no file path) —
  rejected per the mislabeling gap identified above; this is a genuine bug the current
  implementation would hit as soon as two files both define a same-shaped function, not a
  hypothetical.

## 5. Restructuring the CLI scan flow: parse-all-then-analyze

- **Decision**: `src/cli/mod.rs`'s scan flow changes from "parse file, analyze file, repeat" to
  two passes: (1) parse every requested file first, collecting `SourceFile`s for every file that
  parses successfully and a `ScanError` for every one that doesn't (FR-008/Phase 1's existing
  per-file isolation, unchanged in spirit — a broken file still doesn't block the others, and an
  import that would have resolved to a broken file simply can't resolve, falling to the existing
  unresolved-call default, §3); (2) build the naming environment and the whole-scan call graph
  across every successfully-parsed file, run one `compute_summaries` pass over all of them, then
  run per-function analysis (`analyze_function_composed`, unchanged) for every function in every
  file, consulting the shared, multi-file `SummaryTable`.
- **Rationale**: cross-file composition is impossible with the old one-file-at-a-time loop — a
  file's own summary can't be computed by the time an *earlier* file in iteration order needs to
  resolve a call into it. A parse-all-first pass is the minimal restructuring that makes every
  scanned file visible to the naming environment regardless of directory-listing order.
- **Determinism** (constitution Principle III): file processing order for parsing is already
  sorted (`collect_python_files`'s existing `children.sort()`); the naming environment and call
  graph must be built the same deterministic way (e.g., iterating files/functions in sorted-path
  order when constructing graph nodes) so two runs over identical inputs still produce
  byte-identical output, unaffected by any non-deterministic directory-listing order the OS might
  otherwise return.
- **Alternatives considered**: an incremental/streaming approach that starts analyzing files as
  they're parsed and revisits earlier files' unresolved imports once a later file parses —
  rejected as unnecessary complexity: this phase's scope is a single scan invocation over a
  bounded file set (not a long-running incremental build server), so a straightforward two-pass
  structure is simpler, easier to reason about for determinism, and sufficient.

## 6. Coverage-gap and complexity-bound scope

- **Decision**: the defensive work-budget safety valve (Phase 2's `WORK_BUDGET`,
  `engine::summary::DEFAULT_WORK_BUDGET`) extends unchanged in kind to the larger, multi-file call
  graph — no new mechanism, just a bigger graph it can be run against. The same reasoning Phase 2
  established still holds: convergence is provable for any finite call graph (now: finite across
  the whole scanned file set), so this remains a defensive-only safety valve, not a routinely
  triggered path.
- **Rationale**: reuses Phase 2's already-justified design (research.md #3 there) rather than
  inventing a second, phase-specific complexity concept.

## 7. Evaluation corpus for SC-001/SC-002

- **Decision**: verified directly against `tests/fixtures/synth/corpus/python` that no existing
  CWE directory contains more than one non-gold `.py` file — the `bsommers/synth` corpus has no
  multi-file samples at all. SC-001/SC-002 will be validated against new, purpose-built multi-file
  fixtures (mirroring Phase 2's own `tests/fixtures/interprocedural/` pattern, e.g. a new
  `tests/fixtures/crossfile/` directory with paired caller/callee files), not the synth corpus.
- **Rationale**: matches constitution Principle IV's own discipline (the synth corpus is a smoke
  test, never the metric a detection-logic change is justified by) — there's simply no existing
  multi-file material to smoke-test against for this phase regardless.
- **Alternatives considered**: none — this is a factual corpus limitation (verified, not assumed),
  not a design choice with real alternatives.

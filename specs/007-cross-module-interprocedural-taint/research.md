# Phase 0 Research: Cross-Module Interprocedural Taint via a Workspace-Aware Naming Environment

Resolves every open technical question implied by `spec.md` and its Technical Context before
Phase 1 design. Each item: Decision, Rationale, Alternatives considered.

## 1. How a "workspace" of multiple packages is specified — no new CLI surface

**Decision**: A workspace is simply the set of top-level paths already passed to
`flowscope scan <path>...` (`contracts/cli-interface.md`, unchanged since Phase 1). Each top-level
requested path becomes its own **Package Root** for import-resolution purposes. No new flag, no
auto-discovery of package boundaries, no parsing of `pyproject.toml`/`setup.py`/`setup.cfg`.

**Rationale**: Phase 3's `compute_scan_root` (`src/cli/mod.rs`) already accepts multiple top-level
paths and computes one shared common-ancestor directory from them, used as the single base for
absolute-import resolution. Phase 4 only needs to stop collapsing those top-level paths into one
shared ancestor and instead keep each one as its own independent resolution root — a strict
narrowing of existing behavior, not new CLI surface. This also means the user — who already knows
their own workspace's package layout — supplies the correct import-root directories directly (for
a `src`-layout package, that's the `src/` directory itself, not the package's project root),
exactly the same "never guess, the user tells flowscope what to scan" trust model Phase 1-3
already use, extended rather than replaced.

**Alternatives considered**: auto-discovering package roots by walking a single workspace root
looking for `pyproject.toml`/`setup.py` markers — rejected: it would require parsing Python
packaging metadata formats flowscope has no other reason to understand, adds a real dependency
surface (TOML parsing beyond the already-used `serde_yaml`/`serde_json`, or hand-rolled `setup.py`
inspection, which is arbitrary Python and not statically parseable in general), and silently
guesses a project's layout convention (flat vs. `src/`) in exactly the situation the project's
"never guess" discipline warns against. Requiring explicit roots is simpler, has zero new failure
modes, and degrades to exactly Phase 3's existing single-root behavior when only one path is given
(FR-014, SC-006).

## 2. Absolute-import resolution across multiple roots

**Decision**: `resolve_import`'s absolute-import branch (`relative_level == 0`,
`src/engine/naming.rs`) tries every Package Root in turn as the base directory, collecting matches
across **all** roots into one candidate set — exactly as Phase 3 already collects candidate files
within one root — then applies the same ambiguity rule one level up: zero total matches across
every root, or matches in more than one root (or more than one file within a root), both resolve
`Unresolved`. Exactly one match, in exactly one root, resolves.

**Rationale**: This is the minimal generalization of Phase 3's existing algorithm from "one root,
many candidate files" to "many roots, many candidate files" — the ambiguity discipline (FR-006)
is the same rule, just evaluated over a larger candidate set. No new concept is introduced; the
existing `Resolution` enum, `Unresolved` variant, and ambiguity semantics are reused unchanged.

**Alternatives considered**: resolving against roots in priority order (e.g., "prefer the
importing file's own root, then try others") — rejected: silently picking a "closer" root when
another root also matches is exactly the kind of guess FR-006 already forbids for same-root
ambiguity; there is no principled reason one workspace package should take priority over another.

## 3. Relative-import resolution, reformulated to also handle namespace-package crossing

**Decision**: Relative-import resolution (`relative_level >= 1`) is reformulated from Phase 3's
purely physical `Path::parent()` walk into two steps: (a) compute the importing file's own
root-relative dotted package path (its path relative to its **own** owning root, with `.py`
dropped and `/` replaced by `.`, and — unless the file is itself an `__init__.py` — its own last
segment dropped, mirroring Python's real `__package__` semantics), then apply the relative
import's level (`from . import x` truncates zero additional segments from `__package__`; each
further leading dot truncates one more trailing segment) to produce an **equivalent absolute
dotted path**; (b) resolve that absolute dotted path using item 2's exact multi-root algorithm,
unchanged.

**Rationale**: verified directly against Phase 3's existing test fixtures
(`src/engine/naming.rs`'s `relative_import_resolves_against_importing_files_own_directory`) that
this reformulation produces byte-identical results to Phase 3's physical-walk algorithm whenever
there is exactly one Package Root — satisfying FR-014/SC-006 without a special-cased single-root
code path. With more than one root, the same reformulation additionally and correctly resolves
the namespace-package-crossing case FR-005/Acceptance Scenario 3 requires: a relative import whose
computed absolute dotted path (e.g. `mycompany.utils`, from `mycompany.app.handlers` truncated by
one level) matches a file under a **different** Package Root than the importing file's own root —
resolved by the identical multi-root search, with no separate "is this a namespace package"
detection needed at all. The namespace-crossing capability falls out of unifying relative and
absolute resolution into one algorithm, rather than requiring a new mechanism of its own.

**Alternatives considered**: keeping Phase 3's physical-directory-walk algorithm for relative
imports and adding a *second*, separate mechanism specifically for namespace-package crossing —
rejected: two resolution algorithms for what Python treats as one underlying mechanism (relative
imports are always resolved via `__package__`, physically or not) would be strictly more code for
strictly less coverage, and risks the two mechanisms disagreeing on an edge case neither was
designed against.

## 4. Determining a file's own owning root — computed, not stored

**Decision**: A `SourceFile`'s owning Package Root is **not** a new stored IR field. It is computed
on demand — in `engine::naming::build` and anywhere else it's needed (e.g., SARIF serialization,
item 6) — as the longest of the known Package Roots that is a path-prefix of that file's own path.

**Rationale**: every file's path is already unambiguous with respect to the (small, explicitly
user-specified) list of roots — a prefix-match lookup is O(files × roots), trivial at this
project's scale, and avoids widening `SourceFile` (`src/ir/mod.rs`) or `ImportIr` with a field that
exists purely to serve one downstream computation. Keeping the shared IR (Principle I) unchanged
also means `src/ir/parser.rs` needs no Phase 4 changes at all — every change is contained in
`engine::naming` and its callers.

**Alternatives considered**: storing `owning_root: PathBuf` directly on `SourceFile`, populated at
parse time or immediately after — rejected as unnecessary: the parser has no reason to know about
the multi-root workspace concept at all (it parses one file in isolation), and threading the root
list into parsing would blur Principle I's "IR is a language-observed fact about one file," not a
scan-level configuration concern.

## 5. Following an `__init__.py` re-export chain

**Decision**: Phase 3's `from`-import resolution (`resolve_import`'s `Some(name) => ...` branch)
currently only matches `name` against the resolved file's own **directly defined** top-level
functions (`only.functions`). Phase 4 extends this: when `name` isn't directly defined there, check
whether the resolved file's own `imports` re-export it under that same local name (i.e., the
resolved file itself has `from .helpers import run_ping`, and `name == "run_ping"`), and if so,
recursively resolve **that** import — from the resolved file's own perspective, as if it were the
importing file — continuing the chain until a direct definition is found, an import doesn't
resolve, or a fixed recursion-depth bound is hit (whichever comes first). Hitting the bound
resolves `Unresolved`, exactly like any other unresolved case — never a coverage gap on its own
(mirrors FR-010's existing "never a coverage gap for an unresolved import" stance) and never a
crash on a re-export cycle (FR-008).

**Rationale**: a package's `__init__.py` re-exporting its own submodules' names
(`from .helpers import run_ping`) so callers can write `from package import run_ping` instead of
`from package.helpers import run_ping` is one of the most common real Python packaging idioms —
without following it, Phase 4's cross-package detection would silently miss every package that
uses its own public API the idiomatic way, undermining the whole feature for exactly the packages
most likely to have a clean public/internal boundary (i.e., sanitizer-shaped call sites, User
Story 2's own concern). A small fixed recursion bound (an implementation detail, not fixed by this
research — mirrors Phase 2/3's own already-justified complexity-bound precedent) protects against
a pathological or cyclic re-export chain without introducing a new class of "give up" behavior
beyond what Phase 2/3 already established.

**Alternatives considered**: resolving only one level of re-export (no recursion) — rejected as an
arbitrary, unjustified limit once any recursion machinery exists at all; a two-level re-export
chain (`a/__init__.py` re-exporting from `a/b/__init__.py` which itself re-exports from
`a/b/c.py`) is not exotic in a real multi-package project.

## 6. Per-step package identification in output (FR-012)

**Decision**: `CodeFlowStep`'s existing `file` field (Phase 3) is joined by a `package` field
carrying the **owning Package Root's own given path** (item 4's prefix-match result), not a
fabricated distribution or project name. A finding whose steps span more than one root shows a
different `package` value per step; a same-root finding's steps all show the same value.

**Rationale**: flowscope has no reliable way to know a package's *distribution* name (that lives
in `pyproject.toml`/`setup.py` metadata this project deliberately doesn't parse — item 1) — the
Package Root path the user actually gave on the command line is the only honest, always-available
identifier, consistent with never fabricating information the scan wasn't given (the same
discipline that keeps import resolution itself confident-or-unresolved, never guessed).

**Alternatives considered**: deriving a "package name" from the resolved absolute dotted path's
first segment (e.g. `mycompany` for `mycompany.utils`) — rejected as more surprising than helpful
when a workspace's roots aren't namespace-split (the common case, item 2's plain multi-root
scenario), where the dotted path's first segment is just the ordinary top-level module/package
name, not a meaningfully distinct "package" label from the file path already shown.

**Correction found during implementation**: unlike Phase 3's `file` addition to `CodeFlowStep`
(which reused a field slot every step already had, so its *value* — not its presence — was the
only thing that could change, leaving a genuinely single-file finding's message text untouched),
a package label is a brand-new message clause with no Phase 1-3 precedent. Appending it
unconditionally would silently break FR-011/FR-014/SC-006's literal "byte-identical to Phase 3"
commitment for a single-root scan. The implementation therefore only appends the package clause
when the current scan invocation has **more than one** Package Root (`roots.len() > 1`) — a
single-path invocation (every Phase 1-3 test, and Phase 4's own FR-014 case) produces exactly
Phase 3's existing message text, unchanged in every byte.

## 7. Evaluation corpus gap (disclosed, mirrors Phase 3's own precedent)

**Decision**: `bsommers/synth` has no multi-package workspace fixtures (following the same direct
verification Phase 3's own research disclosed for multi-file fixtures) — SC-001/SC-002 require
new, purpose-built multi-package samples, not a reused corpus slice.

**Rationale**: consistent, honest continuation of Phase 3's own disclosed gap
(`005-cross-file-interprocedural-taint/spec.md`'s Assumptions) rather than silently assuming
coverage that doesn't exist. The held-out evaluation harness (`006-evaluation-harness`) remains
the standard this phase's detection logic should eventually be measured against per constitution
Principle IV, though extending the harness itself to ingest multi-package samples is out of this
feature's own scope (spec.md's Input section).

## 8. No new ADR required (constitution Principle II)

**Decision**: Phase 4 introduces no new component and no new implementation-language decision
point — the multi-root naming environment is pure logic extending the already-decided Rust engine
(ADR 0002), operating on the same shared IR (Principle I) Phase 1-3 already established.

**Rationale**: mirrors Phase 3's own Constitution Check conclusion exactly (no new ADR needed
there either) — this feature is a strict extension of an existing, already-justified component's
resolution algorithm, not a new component.

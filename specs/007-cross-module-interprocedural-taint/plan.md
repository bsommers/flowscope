# Implementation Plan: Cross-Module Interprocedural Taint via a Workspace-Aware Naming Environment

**Branch**: `007-cross-module-interprocedural-taint` | **Date**: 2026-09-05 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `/specs/007-cross-module-interprocedural-taint/spec.md`

## Summary

Extends Phase 3's naming environment (`005-cross-file-interprocedural-taint`) from one shared
scan root to N independent Package Roots — one per top-level path already passed to
`flowscope scan <path>...` (no new CLI surface, research.md #1). Absolute-import resolution tries
every root instead of one (research.md #2); relative-import resolution is reformulated as
"compute the importing file's own root-relative dotted package path, truncate per the import's
level, resolve the resulting absolute path the same multi-root way" — a change verified to
produce byte-identical results to Phase 3's physical-directory-walk algorithm in the single-root
case, while additionally and correctly handling a relative import that functionally crosses into
a sibling package via a shared namespace, with no separate namespace-package mechanism needed
(research.md #3). `from`-import resolution additionally follows a resolved file's own `__init__.py`
re-export of the requested name, recursively, up to a fixed depth bound (research.md #5) — closing
the single most common real-world packaging idiom Phase 3's simpler direct-definition-only lookup
would otherwise miss entirely for cross-package calls. No IR field is added: a file's owning
Package Root is computed by prefix-match against the known root list wherever needed, not stored
(research.md #4). Every unresolved case (an import into a real third-party dependency outside the
workspace, or a genuinely ambiguous multi-root match) falls through to Phase 3's existing
unresolved-import default, unchanged — never a coverage gap on its own (FR-010). A single-path
invocation remains exactly Phase 3's own single-root behavior, byte-identical (FR-014, SC-006).

## Technical Context

**Language/Version**: Rust (stable channel) — unchanged from Phase 1-3 (ADR 0002). Target *source*
language remains Python 3 (ADR 0001); this feature adds no new source language.

**Primary Dependencies**: unchanged — `tree-sitter`/`tree-sitter-python`, `petgraph`,
`serde`/`serde_json`, `clap`. No new crate: multi-root resolution and re-export-chain following
are pure logic over the already-parsed `ImportIr`/`SourceFile` IR (`src/ir/mod.rs`), untouched by
this feature (research.md #4) — no new parsing capability is needed, unlike Phase 3's own
`import`/`from...import` grammar addition.

**Storage**: unchanged in kind from Phase 2/3 — `.flowscope/summary-cache.json` (ADR 0003). No
schema change: the cache key already hashes each function's own file path (Phase 3's research.md
#4 fix), and file paths remain globally unique regardless of which Package Root produced them, so
no further re-keying is needed.

**Testing**: `cargo test`, extending Phase 3's suite — new integration tests for absolute
cross-package imports, `__init__.py` re-export following, namespace-package relative-import
crossing (US1), multi-package transitive chains, cross-package sanitizer composition (US2),
per-step package attribution in output (US3), cross-package import cycles (FR-008), imports into
a workspace-external dependency correctly *not* becoming coverage gaps (FR-010), and a full re-run
of Phase 1-3's existing suites unmodified as the FR-011/FR-014 regression check (`quickstart.md`).
New unit tests in `src/engine/naming.rs` directly verifying the relative-import reformulation
(research.md #3) against Phase 3's own existing single-root test cases, proving equivalence rather
than merely asserting it in prose.

**Target Platform**: unchanged — Linux CI runners primarily, no OS-specific dependency.

**Project Type**: single-project CLI tool (Option 1 structure below) — unchanged.

**Performance Goals**: no fixed numeric SLA, same stance as Phase 1-3 — tracked per constitution's
Development Workflow and Quality Gates section. The existing complexity-bound safety valve is
reused unchanged in kind, now also bounding the `__init__.py` re-export-chain recursion
(research.md #5) in addition to Phase 2/3's existing SCC/fixed-point work budget.

**Constraints**:
- Deterministic, reproducible output unchanged (constitution Principle III) — multi-root
  resolution must be a pure function of the scanned inputs and the requested top-level paths,
  never dependent on root evaluation order (`contracts/multi-root-resolution-addendum.md`'s
  Determinism note).
- Phase 1-3's existing single-package findings and their shape MUST NOT change (FR-011, FR-014;
  `quickstart.md`'s regression checks).
- Import resolution does not extend into third-party/installed dependencies (site-packages,
  virtual environments, `sys.path`) — a settled scope boundary (spec.md's Input section), not
  deferred to a future phase's ambiguity but a deliberate, permanent-for-this-feature exclusion.
- Resolution MUST NOT guess when more than one Package Root (or, within a root, more than one
  file) could plausibly satisfy an import (FR-006) — resolves to "unresolved," handled per Phase
  3's existing unresolved-call default.
- `__init__.py` re-export-chain following MUST terminate on a cycle or a fixed depth bound without
  crashing (FR-008), resolving "unresolved" rather than a coverage gap (research.md #5).

**Scale/Scope**: same 9 CWE classes and Python frontend as Phase 1-3 (no new rule class or
language). Analysis scope extends from same-directory, multi-file chains to cross-package chains
of any depth (FR-001/FR-002) among Package Roots included in one invocation — still bounded to
that invocation's own requested top-level paths (no cross-package-and-also-installed-dependency
hybrid resolution).

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-checked after Phase 1 design below.*

| Principle | Status | Notes |
|---|---|---|
| I. Language-Agnostic Semantic Architecture | PASS | No change to the shared IR (`ImportIr`, `SourceFile` — research.md #4): this feature is entirely a change to how the already-parsed IR is *resolved*, not to what's parsed. The multi-root resolution algorithm itself (try every root, never guess when ambiguous) is as language-agnostic in shape as Phase 3's own algorithm was — only the exact `import` grammar it operates on is Python-specific, unchanged from Phase 1-3. |
| II. Language Selection by Fitness, Not Default | PASS | No new component and no new implementation-language decision point (research.md #8) — pure logic extending the already-decided Rust engine (ADR 0002). No new ADR required, mirroring Phase 3's own identical conclusion. |
| III. Deterministic, Symbolic Core (NON-NEGOTIABLE) | PASS | No LLM/probabilistic component. Multi-root resolution is a pure function of parsed inputs and the requested top-level paths (`contracts/multi-root-resolution-addendum.md`'s Determinism note); the relative-import reformulation is verified equivalent to Phase 3's existing deterministic algorithm in the single-root case (research.md #3), not merely assumed so. |
| IV. Anti-Overfitting Evaluation Discipline | PASS (with a disclosed corpus gap, mirroring Phase 3) | No new sanitizer/source/sink pattern is added — this feature composes Phase 1's existing, already-justified rules across a new boundary. research.md #7 discloses, rather than glosses over, that `bsommers/synth` has no multi-package workspace samples, so SC-001/SC-002 need new purpose-built fixtures — the correct, consistent application of Principle IV's smoke-test-only stance. |
| V. Incremental, Compositional Scalability | PASS (this feature extends the mechanism further) | Directly extends Principle V's compositional-summary language across a package boundary in addition to Phase 3's file boundary — the same `FunctionSummary` mechanism, reaching further. Incremental re-use (FR-013) and an explicit, reported give-up path (FR-009) are both reused, not reinvented; the new re-export-chain recursion bound (research.md #5) is the same kind of explicit, bounded defensive valve Principle V already mandates, not a new concept. |
| VI. Native Taxonomy & Explainability | PASS | Cross-package findings keep the same CWE-tagged `ruleId` contract (unchanged); `codeFlows` steps now also identify which package they belong to (`data-model.md`'s `CodeFlowStep.package`; `contracts/cli-interface-addendum.md`), strictly improving explainability over Phase 3's package-blind (because previously never package-crossing) paths. |

**No new violations.** No new component requiring its own ADR was introduced (Principle II) — the
relative-import reformulation (research.md #3) is verified backward-compatible with Phase 3's
existing algorithm for the case that matters for regression (one root), not a new design
requiring independent justification beyond what's already in research.md.

## Project Structure

### Documentation (this feature)

```text
specs/007-cross-module-interprocedural-taint/
├── plan.md               # This file (/speckit-plan command output)
├── research.md           # Phase 0 output (/speckit-plan command)
├── data-model.md          # Phase 1 output (/speckit-plan command)
├── quickstart.md          # Phase 1 output (/speckit-plan command)
├── contracts/             # Phase 1 output (/speckit-plan command)
│   ├── multi-root-resolution-addendum.md
│   └── cli-interface-addendum.md
└── tasks.md               # Phase 2 output (/speckit-tasks command - NOT created by /speckit-plan)
```

No new ADRs — see Constitution Check (Principle II). Phase 1-3's `decisions/0001`-`0003` continue
to govern unchanged; `decisions/0004` (the evaluation harness's Python choice) is unrelated to
this feature.

### Source Code (repository root)

```text
src/
├── ir/                # UNCHANGED — no new grammar, no new IR field (research.md #4)
├── rules/              # unchanged Phase 1 DetectionRule loader — no new rule kinds needed
├── engine/
│   ├── naming.rs           # extended: multi-root absolute resolution (research.md #2),
│   │                       # relative-import reformulation via equivalent absolute path
│   │                       # (research.md #3), __init__.py re-export-chain following with a
│   │                       # depth bound (research.md #5), owning-root prefix-match lookup
│   │                       # (research.md #4) — the entire feature's logic lives here
│   ├── summary.rs          # extended only insofar as it calls into the now-multi-root-aware
│   │                       # naming environment unchanged in its own call-graph/SCC logic
│   ├── propagate.rs        # unchanged — already consults the naming environment via
│   │                       # `resolve_call_target`, which keeps its existing signature/shape
│   ├── model.rs            # extended: CodeFlowStep.package (data-model.md)
│   └── cache.rs            # unchanged — cache key already file-path-qualified (Phase 3)
├── sarif/
│   └── serialize.rs        # extended: each codeFlow step's message embeds its package
│                           # (Phase 3's file-embedding precedent, one field wider)
└── cli/
    └── mod.rs               # extended: `compute_scan_root`'s single shared root is replaced by
                            # a per-top-level-path Package Root list (research.md #1); the rest
                            # of the scan flow (parse every file, then analyze the whole set)
                            # is structurally unchanged from Phase 3

tests/
├── contract/          # + multi-root resolution shape tests, re-export-chain recursion-bound
│                      # regression test
├── integration/       # + cross-package US1/US2/US3 fixtures, namespace-relative-import
│                      # crossing, cross-package import-cycle termination, external-dependency-
│                      # is-not-a-coverage-gap, single-package regression (quickstart.md)
└── fixtures/crossmodule/  # NEW: multi-package-root fixture sets this phase needs (no existing
                          # synth or Phase 1-3 fixture is multi-package — research.md #7)
```

**Structure Decision**: extends Phase 1-3's single-project CLI (Option 1) — no new crate or
multi-package split (ironic phrasing acknowledged: flowscope-the-project stays one Rust crate even
though it now analyzes multi-package *targets*). All new logic is contained in
`engine::naming.rs` — the same module Phase 3 introduced specifically to own "which file/function
does this import even refer to" as its own concern, separate from `summary.rs`'s "how do I compute
one function's facts and compose them at a call site." Phase 4 is the intended future extension
Phase 3's own Structure Decision explicitly named this seam for
(`005.../plan.md`: "it gives a future Phase 4... an obvious, isolated seam to extend without
touching the composition algorithm itself") — and that prediction holds: `summary.rs` and
`propagate.rs` need no logic changes, only to keep calling `naming.rs`'s existing entry points.

## Complexity Tracking

*No entries — Constitution Check reports no unjustified violations, and no new component requires
a Principle II ADR. The relative-import reformulation (research.md #3) replaces one algorithm with
a more general one proven equivalent on the case that must not regress, rather than adding a
second parallel algorithm — the alternative (keeping two separate relative-import code paths, one
physical and one namespace-aware) is the option that would have actually introduced unjustified
complexity.*

## Post-Design Constitution Re-Check

Re-evaluated after Phase 1 design (`data-model.md`, `contracts/`, `quickstart.md`):

- **I**: unchanged — PASS. `data-model.md` confirms zero new IR fields; every entity added
  (Package Root, extended Naming Environment, extended `CodeFlowStep`) is either a resolution-time
  computation or an output-shape addition, not a new parsed-language concept.
- **II**: unchanged — PASS. No component was introduced during design that lacks an ADR; none was
  needed (Constitution Check above).
- **III**: reinforced — PASS. `contracts/multi-root-resolution-addendum.md`'s explicit Determinism
  note, and research.md #3's direct verification against Phase 3's own existing test case, make
  Principle III concretely testable and already partially demonstrated for the two extended
  resolution rules, not merely asserted.
- **IV**: unchanged — PASS. No new sanitizer/source/sink pattern added during design; the
  disclosed corpus gap (research.md #7) is handled honestly, consistent with Phase 3's own
  precedent.
- **V**: reinforced — PASS. `data-model.md`'s Naming Environment extension and Cross-Package Call
  Site entity are exactly BETTER_SCANNER.md §5.7's Phase 4 goal, made concrete and testable; the
  re-export-chain recursion bound is a direct, justified extension of Principle V's existing
  explicit-give-up discipline.
- **VI**: reinforced — PASS. `data-model.md`'s `CodeFlowStep.package` extension and
  `contracts/cli-interface-addendum.md`'s per-step package identification make the cross-package
  explainability requirement testable, not just descriptive.

No new violations introduced by design. Gate: **PASS**, ready for `/speckit-tasks`.

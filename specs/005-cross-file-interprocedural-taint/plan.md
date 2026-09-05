# Implementation Plan: Cross-File Interprocedural Taint via a Naming Environment

**Branch**: `005-cross-file-interprocedural-taint` | **Date**: 2026-09-04 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `/specs/005-cross-file-interprocedural-taint/spec.md`

## Summary

Extends Phase 2's function-summary composition (`004-intrafile-function-summaries`) across file
boundaries: parses `import`/`from ... import` statements (a genuinely new IR capability — today
they're entirely unparsed, research.md #1-2), builds a per-scan **naming environment** resolving
an imported name to the specific scanned file/function it refers to (BETTER_SCANNER.md §5.4), and
extends the existing SCC/fixed-point summary computation to run over a call graph spanning every
scanned file instead of one file at a time. This requires re-keying `FunctionSummary`/the call
graph by `(file, function, cwe)` instead of `(function, cwe)` — two different files' same-named
functions must not collide — and restructuring the CLI scan flow from "parse-then-analyze one file
at a time" to "parse every file, then analyze the whole set" (research.md #5), since a file's
summary must be resolvable regardless of directory-listing order. An import that can't be resolved
to a scanned file (a stdlib/third-party import, or a genuinely ambiguous match) falls through to
Phase 2's already-shipped conservative default, unchanged — never a coverage gap on its own
(FR-008). Phase 1/2's own single-file findings are left entirely unmodified (FR-009).

## Technical Context

**Language/Version**: Rust (stable channel) — unchanged from Phase 1/2 (ADR 0002). Target
*source* language remains Python 3 (ADR 0001); this feature adds no new source language.

**Primary Dependencies**: unchanged — `tree-sitter`/`tree-sitter-python` (now also parsing
`import_statement`/`import_from_statement` top-level nodes, research.md #2), `petgraph` (the
call-graph/SCC machinery Phase 2 already uses, now spanning multiple files), `serde`/`serde_json`
(cache), `clap`. No new crate — the naming environment is pure logic over already-parsed IR, not a
new library concern.

**Storage**: unchanged in kind from Phase 2 — `.flowscope/summary-cache.json` (ADR 0003), with an
additive schema change (`contracts/summary-cache-schema-addendum.md`): the cache key now also
hashes the function's own file path, and each stored entry carries a `file` field, so two
different files' structurally identical functions no longer collide on the same cache key
(research.md #4 — a genuine correctness gap in Phase 2's cache-key computation once summaries span
multiple files, not merely a naming nicety).

**Testing**: `cargo test`, extending Phase 2's suite — new integration tests for `from`-import and
module-attribute cross-file detection (US1), transitive cross-file chains, cross-file sanitizer
composition (US2), per-step file attribution in output (US3), import cycles (FR-006), and
unresolved/external imports correctly *not* becoming coverage gaps (FR-008) — plus a full re-run
of Phase 1/2's existing suites unmodified as the FR-009 regression check (`quickstart.md`).

**Target Platform**: unchanged — Linux CI runners primarily, no OS-specific dependency.

**Project Type**: single-project CLI tool (Option 1 structure below) — unchanged.

**Performance Goals**: no fixed numeric SLA, same stance as Phase 1/2 — tracked per constitution's
Development Workflow & Quality Gates section. The defensive work-budget safety valve (Phase 2's
`DEFAULT_WORK_BUDGET`) is reused unchanged in kind, now guarding a larger, multi-file graph
(research.md #6).

**Constraints**:
- Deterministic, reproducible output unchanged (constitution Principle III) — naming-environment
  resolution must be a pure function of the scanned inputs, never dependent on filesystem
  iteration order (`contracts/naming-environment-resolution.md`'s determinism note).
- Phase 1/2's existing single-file findings and their shape MUST NOT change (FR-009;
  `quickstart.md`'s regression check).
- Import resolution is scoped to the current scan's own input files only — no dependency on
  Python's real module search path (`sys.path`, installed packages, virtual environments); that
  remains explicitly Phase 4's scope (spec Assumptions; research.md #3).
- An import resolution MUST NOT guess when more than one scanned file could plausibly satisfy it
  (FR-004) — it resolves to "unresolved," handled per Phase 2's existing unresolved-call default.

**Scale/Scope**: same 9 CWE classes and Python frontend as Phase 1/2 (no new rule class or
language). Analysis scope extends from same-file, multi-function chains to cross-file chains of
any depth (FR-001/FR-002) among files scanned together in one invocation — still bounded to that
invocation's own inputs (no cross-package/installed-dependency resolution).

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-checked after Phase 1 design below.*

| Principle | Status | Notes |
|---|---|---|
| I. Language-Agnostic Semantic Architecture | PASS | `ImportIr` (`data-model.md`) extends the same shared per-file IR (Principle I) with a new, genuinely-observed grammar shape (`import`/`from...import`), following the same "parse what the corpus/real code actually uses" discipline as every other IR addition to date — not a Python-specific analysis mechanism, since the naming-environment *algorithm* (resolve a dotted path against a scanned file set) is language-agnostic in shape, only its exact `import` grammar parsing is Python-specific (as `parse_file` already is entirely). |
| II. Language Selection by Fitness, Not Default | PASS | No new component and no new implementation-language decision point — the naming environment and cross-file call graph are pure logic extending the already-decided Rust engine (ADR 0002) and the already-decided cache store (ADR 0003, itself only gaining an additive schema field, not a new storage choice). No new ADR required. |
| III. Deterministic, Symbolic Core (NON-NEGOTIABLE) | PASS | No LLM/probabilistic component. Naming-environment resolution is a pure function of parsed inputs (`contracts/naming-environment-resolution.md`'s determinism note); the multi-file SCC/fixed-point composition reuses Phase 2's already-deterministic algorithm (order-independent convergence) over a larger graph. |
| IV. Anti-Overfitting Evaluation Discipline | PASS (with a disclosed corpus gap) | No new sanitizer/source/sink pattern is added — this feature composes Phase 1's existing, already-justified rules across a new boundary, it doesn't add detection logic of its own. research.md #7 discloses, rather than glosses over, that `bsommers/synth` has no multi-file samples at all (verified directly), so SC-001/SC-002 need new purpose-built fixtures — the correct application of Principle IV's smoke-test-only stance, not a gap in it. |
| V. Incremental, Compositional Scalability | PASS (this feature *is* the mechanism, extended) | Directly extends Principle V's own compositional-summary language across a file boundary — the naming environment is exactly the "cross-file... linking" mechanism BETTER_SCANNER.md §5.4 names as the companion to function summaries (§5.3, Phase 2's own mechanism). Incremental re-use (FR-011) and an explicit, reported give-up path (FR-007) are both reused, not reinvented. |
| VI. Native Taxonomy & Explainability | PASS | Cross-file findings keep the same CWE-tagged `ruleId` contract (unchanged); `codeFlows` now identify both file and function per step (`contracts/cli-interface-addendum.md`; `data-model.md`'s `CodeFlowStep` extension), strictly improving explainability over Phase 2's file-blind (because previously never file-crossing) paths. |

**No new violations.** No new component requiring its own ADR was introduced (Principle II) — the
one design decision with real correctness weight (research.md #4's cache-key file-path fix) is a
bug-fix-shaped correction to an existing, already-decided component's key derivation, not a new
storage or language choice.

## Project Structure

### Documentation (this feature)

```text
specs/005-cross-file-interprocedural-taint/
├── plan.md              # This file (/speckit-plan command output)
├── research.md          # Phase 0 output (/speckit-plan command)
├── data-model.md         # Phase 1 output (/speckit-plan command)
├── quickstart.md         # Phase 1 output (/speckit-plan command)
├── contracts/            # Phase 1 output (/speckit-plan command)
│   ├── naming-environment-resolution.md
│   ├── summary-cache-schema-addendum.md
│   └── cli-interface-addendum.md
└── tasks.md              # Phase 2 output (/speckit-tasks command - NOT created by /speckit-plan)
```

No new ADRs — see Constitution Check (Principle II). Phase 1/2's `decisions/0001`-`0003` continue
to govern unchanged.

### Source Code (repository root)

```text
src/
├── ir/
│   ├── mod.rs         # extended: SourceFile.imports: Vec<ImportIr> (data-model.md)
│   └── parser.rs      # extended: parse import_statement/import_from_statement top-level nodes
├── rules/             # unchanged Phase 1 DetectionRule loader — no new rule kinds needed
├── engine/
│   ├── model.rs           # extended: CodeFlowStep.file; FunctionSummary/CallSite now
│   │                      # file-qualified (data-model.md)
│   ├── propagate.rs       # extended: cross-file call resolution consults the naming
│   │                      # environment before falling to same-file/conservative defaults
│   ├── summary.rs         # extended: multi-file call graph construction and SCC/fixed-point
│   │                      # driver (was per-file); SummaryTable/FunctionIndex re-keyed by
│   │                      # (file, function, cwe) (research.md #4)
│   ├── naming.rs           # NEW: builds the naming environment from every scanned file's
│   │                      # ImportIr set (contracts/naming-environment-resolution.md)
│   └── cache.rs            # extended: cache key hashes the function's file path too
│                          # (contracts/summary-cache-schema-addendum.md)
├── sarif/
│   └── serialize.rs        # extended: each codeFlow step's message embeds its file (Phase 2's
│                          # function-embedding precedent); artifactLocation.uri per step now
│                          # correctly varies within one finding's codeFlows
└── cli/
    └── mod.rs               # restructured: parse every requested file first, then build the
                            # naming environment + whole-scan call graph, then analyze every
                            # function across every file (research.md #5) — was one file at a
                            # time end-to-end

tests/
├── contract/          # + naming-environment resolution shape tests, cache-key file-path
│                      # collision regression test
├── integration/       # + cross-file US1/US2/US3 fixtures, import-cycle termination,
│                      # unresolved/external-import-is-not-a-coverage-gap, single-file
│                      # regression (quickstart.md)
└── fixtures/crossfile/  # NEW: multi-file fixture pairs/triples this phase needs (no
                        # existing synth or Phase 2 fixture is multi-file — research.md #7)
```

**Structure Decision**: extends Phase 1/2's single-project CLI (Option 1) — no new crate or
multi-package split. One new module, `engine/naming.rs`, is added alongside Phase 2's
`engine/summary.rs` rather than folded into it: `summary.rs` remains "how do I compute one
function's facts and compose them at a call site," while `naming.rs` owns the separate concern of
"which file/function does this import even refer to" — the same clean separation of concerns
Phase 2's own Structure Decision established for `summary.rs` vs. `cache.rs`, and it gives a
future Phase 4 (cross-module resolution, BETTER_SCANNER.md §5.7) an obvious, isolated seam to
extend without touching the composition algorithm itself.

## Complexity Tracking

*No entries — Constitution Check reports no unjustified violations, and no new component requires
a Principle II ADR. The re-keying of `SummaryTable`/the cache by file path (research.md #4) is a
correctness fix to an existing mechanism's key derivation, not new complexity introduced by
choice — the alternative (leaving it content-only-keyed) is the option that would actually be
unjustified, since it silently mislabels cross-file explainability output once two files share a
function shape.*

## Post-Design Constitution Re-Check

Re-evaluated after Phase 1 design (`data-model.md`, `contracts/`, `quickstart.md`):

- **I**: unchanged — PASS. `ImportIr` and the `Naming Environment` (`data-model.md`) are both
  IR-shaped facts about the existing shared IR/scan model, not new Python-specific analysis logic
  beyond the grammar parsing itself.
- **II**: unchanged — PASS. No component was introduced during design that lacks an ADR; none was
  needed (Constitution Check above).
- **III**: reinforced — PASS. `contracts/naming-environment-resolution.md`'s explicit determinism
  note and `contracts/cli-interface-addendum.md`'s unchanged determinism contract make Principle
  III concretely testable for the two new/extended artifacts this feature touches.
- **IV**: unchanged — PASS. No new sanitizer/source/sink pattern added during design; the disclosed
  corpus gap (research.md #7) is handled honestly, not glossed over.
- **V**: reinforced — PASS. `data-model.md`'s extensions to `FunctionSummary`/`Call Site` and the
  new `Naming Environment` entity are exactly BETTER_SCANNER.md §5.4's described mechanism, made
  concrete and testable.
- **VI**: reinforced — PASS. `data-model.md`'s `CodeFlowStep.file` extension and
  `contracts/cli-interface-addendum.md`'s per-step `artifactLocation.uri` requirement make the
  cross-file explainability requirement testable, not just descriptive.

No new violations introduced by design. Gate: **PASS**, ready for `/speckit-tasks`.

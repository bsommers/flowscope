# Implementation Plan: Intra-File Interprocedural Taint via Function Summaries

**Branch**: `004-intrafile-function-summaries` | **Date**: 2026-09-04 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `/specs/004-intrafile-function-summaries/spec.md`

## Summary

Extend flowscope's existing intraprocedural taint engine (`001-single-function-taint`) with a
compositional, per-function, per-CWE **function summary** layer (constitution Principle V) so that
taint flows spanning a chain of same-file function calls — of any depth (`/speckit-clarify`
decision) — are detected with the same precision Phase 1 already applies within one function:
sinks are flagged, sanitization inside a callee is honored (not blindly overridden by Phase 1's
existing conservative call default), and the reported path spans every crossed function in true
order. Summaries are computed bottom-up over the same-file call graph via SCC condensation +
fixed-point iteration (research.md #3), so recursion terminates provably, and are persisted to a
small JSON cache (ADR 0003) keyed by a version-stable content hash so an unchanged file's re-scan
reuses prior work (FR-010). Phase 1's own single-function findings are left entirely unmodified
(FR-008) — this feature only adds new, more precise, cross-function-attributed findings and a new
explicit coverage-gap signal for the (provably rare, defensively bounded) case where summary
computation can't complete.

## Technical Context

**Language/Version**: Rust (stable channel) — unchanged from Phase 1 (ADR 0002). Target *source*
language remains Python 3 (ADR 0001); this feature adds no new source language.

**Primary Dependencies**: `petgraph` (already present, ADR 0002/research.md §5 — now also used for
same-file call-graph construction and `petgraph::algo::tarjan_scc`, research.md #3), `serde`/
`serde_json` (already present — reused for the summary cache file, ADR 0003), one new small crate
for a version-stable, non-cryptographic content hash (e.g. `twox-hash` or `fxhash` — exact crate
pinned in `Cargo.toml` at implementation time; research.md #6 explains why `std::hash::Hasher`'s
default is unsuitable here). `clap`, `tree-sitter`/`tree-sitter-python` unchanged.

**Storage**: `.flowscope/summary-cache.json` (ADR 0003; `contracts/summary-cache-schema.md`) — a
plain JSON file, not a database; purely a performance optimization, safe to delete at any time.

**Testing**: `cargo test`, extending Phase 1's suite — new integration tests for single-hop and
multi-hop cross-function detection (US1), helper-internal-sanitization suppression (US2),
cross-function path shape (US3), mutual-recursion termination (FR-005), independent per-call-site
evaluation (FR-004), cache-reuse-on-unchanged-input (FR-010), and coverage-gap notification shape
(FR-006) — plus a full re-run of Phase 1's existing suite unmodified as the FR-008 regression
check (`quickstart.md`).

**Target Platform**: unchanged from Phase 1 — Linux CI runners primarily, no OS-specific
dependency.

**Project Type**: single-project CLI tool (Option 1 structure below) — unchanged from Phase 1.

**Performance Goals**: no fixed numeric SLA, same stance as Phase 1 (research.md #9 there) —
tracked per constitution's Development Workflow & Quality Gates section, not assumed in advance.
The one *bounded* performance-adjacent commitment is FR-006's defensive work-budget safety valve
(research.md #3), which is a correctness/termination safeguard, not a throughput target.

**Constraints**:
- Deterministic, reproducible output unchanged (constitution Principle III) — including the
  coverage-gap notification itself (`contracts/coverage-gap-output.md`'s determinism note).
- Phase 1's existing single-function findings and their shape MUST NOT change (FR-008;
  `quickstart.md`'s regression check).
- Same-file scope only — no cross-file/cross-module symbol resolution (spec Assumptions; deferred
  to Phase 3/4, BETTER_SCANNER.md §5.7).
- The persisted cache MUST degrade safely: missing/corrupt/version-mismatched cache data is always
  treated as a full cache miss, never a load error or a wrong answer (`contracts/summary-cache-schema.md`).

**Scale/Scope**: same 9 CWE classes and Python frontend as Phase 1 (no new rule class or
language). Analysis scope extends from single-function to same-file, multi-function, arbitrary-depth
call chains (FR-001/FR-002), still bounded to one file at a time (no cross-file linking).

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-checked after Phase 1 design below.*

| Principle | Status | Notes |
|---|---|---|
| I. Language-Agnostic Semantic Architecture | PASS | No IR change beyond an additive `CodeFlowStep.function` field (`data-model.md`); the shared AST+CFG+DFG IR from Phase 1 is reused unmodified — cross-function composition is a new *analysis* layer over the existing per-file IR, not a Python-specific mechanism. |
| II. Language Selection by Fitness, Not Default | PASS | ADR 0003 written before implementation, scoring ≥2 candidates for the one new component this feature introduces (the summary store), against the same four required criteria. No other new component requires its own ADR — the summary/call-graph computation itself lives inside the existing Rust taint engine (ADR 0002's scope), not a separately-chosen language. |
| III. Deterministic, Symbolic Core (NON-NEGOTIABLE) | PASS | No LLM/probabilistic component. SCC/fixed-point composition is a deterministic, provably-terminating algorithm (research.md #3) — the fixed-point order itself doesn't affect the result since each fact is monotonic (`false → true` only), so iteration order can't introduce nondeterminism. The persisted cache is explicitly non-load-bearing for correctness (ADR 0003; a miss just recomputes). |
| IV. Anti-Overfitting Evaluation Discipline | PASS | New/changed sanitizer recognition is reused unchanged from Phase 1's existing, already-justified rule set (`rules/python/*.yaml`) — this feature composes existing rules across function boundaries, it does not add new sanitizer patterns tuned to any specific corpus sample. `quickstart.md`'s samples are illustrative fixtures for validating the *mechanism*, not new detection-logic tuning targets. |
| V. Incremental, Compositional Scalability | PASS (this feature *is* the mechanism) | Directly implements Principle V's own language: per-function summaries (`data-model.md`'s `FunctionSummary`) composed at call sites (research.md #5), incremental re-summarization keyed on source/callee-summary change (FR-010, research.md #6), and an explicit, reported give-up path (FR-006) rather than a silent skip — this is the first feature to actually exercise every clause of Principle V, not merely stay clear of it (contrast Phase 1's plan.md, which scoped Principle V out entirely). |
| VI. Native Taxonomy & Explainability | PASS | Cross-function findings keep the same CWE-tagged `ruleId` contract (unchanged from Phase 1); `codeFlows` now span multiple functions with each step attributable (research.md #5; `data-model.md`'s `CodeFlowStep.function`), strictly improving explainability over Phase 1's single-function-only paths. |

**No new violations.** The one new component (the summary cache store) has its required ADR
(0003) written before this plan's design phase, per Principle II.

## Project Structure

### Documentation (this feature)

```text
specs/004-intrafile-function-summaries/
├── plan.md              # This file (/speckit-plan command output)
├── research.md          # Phase 0 output (/speckit-plan command)
├── data-model.md         # Phase 1 output (/speckit-plan command)
├── quickstart.md         # Phase 1 output (/speckit-plan command)
├── contracts/            # Phase 1 output (/speckit-plan command)
│   ├── coverage-gap-output.md
│   └── summary-cache-schema.md
└── tasks.md              # Phase 2 output (/speckit-tasks command - NOT created by /speckit-plan)
```

Governing ADRs (constitution Principle II) live outside the feature directory, at the repo root:

```text
decisions/
├── 0001-phase1-target-source-language.md   # unchanged, still governs target language
├── 0002-implementation-language.md         # unchanged, still governs implementation language
└── 0003-function-summary-store.md          # new — this feature's one new component
```

### Source Code (repository root)

```text
src/
├── ir/            # unchanged Phase 1 shared IR (Principle I); +1 additive field, see data-model.md
├── rules/         # unchanged Phase 1 DetectionRule loader — no new rule kinds needed
├── engine/
│   ├── model.rs       # extended: CodeFlowStep.function; ScanRun.coverage_gaps (data-model.md)
│   ├── propagate.rs   # extended: per-parameter taint provenance (research.md #4) instead of
│   │                  # a flat tainted/untainted map; same-file calls now consult a summary
│   │                  # instead of always falling through to the conservative default
│   ├── summary.rs     # NEW: FunctionSummary computation — same-file call-graph construction,
│   │                  # petgraph::algo::tarjan_scc condensation, bottom-up fixed-point
│   │                  # composition (research.md #3), cross-function path splicing (research.md #5)
│   └── cache.rs        # NEW: summary cache load/save, content-hash key computation
│                        # (research.md #6; contracts/summary-cache-schema.md)
├── sarif/         # extended: coverage-gap toolExecutionNotification shape
│                  # (contracts/coverage-gap-output.md) alongside Phase 1's existing
│                  # parse-error notification
└── cli/           # extended: FLOWSCOPE_CACHE_DIR override (contracts/summary-cache-schema.md),
                   # mirroring the existing FLOWSCOPE_RULES_DIR convention

rules/python/      # unchanged — same 9-CWE rule set, no new rule kind needed for cross-function
                   # composition (a callee's own sanitizer rules already apply inside its own
                   # per-CWE walk; composition reuses those results, it doesn't need new rules)

tests/
├── contract/      # + coverage-gap SARIF shape test, summary-cache schema round-trip test
└── integration/   # + cross-function US1/US2/US3 fixtures, recursion termination,
                   # cache-reuse, coverage-gap fixture (quickstart.md)

# Note: Phase 1's tests/unit/ directory exists but is unused — its actual per-module unit tests
# are inline #[cfg(test)] mod tests blocks in src/ (e.g. src/ir/cfg.rs). This feature follows that
# same real convention: new unit tests for summary.rs/cache.rs (SCC/fixed-point correctness,
# content-hash stability, corrupt/missing-cache fallback) are added as #[cfg(test)] mod tests
# blocks inside those files, not new files under tests/unit/.
```

**Structure Decision**: extends Phase 1's single-project CLI (Option 1) — no new crate or
multi-package split. Two new modules (`engine/summary.rs`, `engine/cache.rs`) are added alongside
Phase 1's existing `engine/propagate.rs` rather than replacing it: `propagate.rs` remains the
per-function walk (now also usable, unmodified in its core shape, as the per-parameter walk that
`summary.rs` drives to build each `FunctionSummary`), while `summary.rs` owns the call-graph-level
composition that's genuinely new. This mirrors Phase 1's own module-boundary rationale (`plan.md`'s
Structure Decision there) — each Constitution Check gate area gets a clean seam, and a future
Phase 3 (cross-file linking, BETTER_SCANNER.md §5.7) has an obvious place to extend
`summary.rs`'s call-graph construction to span files rather than needing a rewrite.

## Complexity Tracking

*No entries — Constitution Check reports no unjustified violations. The one new component (the
summary cache store) is justified via ADR 0003 per Principle II's own process, not an ad hoc
complexity trade-off; the one new dependency (a version-stable non-cryptographic hash crate) is
justified in research.md #6 against Principle II's fitness criteria, not adopted by default.*

## Post-Design Constitution Re-Check

Re-evaluated after Phase 1 design (`data-model.md`, `contracts/`, `quickstart.md`):

- **I**: unchanged — PASS. `data-model.md`'s new entities (`FunctionSummary`, `CallSite`,
  `CoverageGapFinding`) are all IR-shaped facts about the existing shared IR, not new
  Python-specific structures.
- **II**: reinforced — PASS. ADR 0003 exists and is referenced by both `research.md` and
  `contracts/summary-cache-schema.md`; no component was introduced during design without one.
- **III**: reinforced — PASS. `contracts/coverage-gap-output.md`'s determinism note and
  `contracts/summary-cache-schema.md`'s "cache miss never produces a wrong answer" rule make
  Principle III concretely testable for the two new artifacts this feature adds, not just
  aspirational.
- **IV**: unchanged — PASS. No new sanitizer/source/sink pattern was added during design;
  `quickstart.md`'s fixtures are validation samples for the composition mechanism, not tuned
  detection logic.
- **V**: reinforced — PASS. This is the feature Principle V describes — bottom-up compositional
  summaries (research.md #3), explicit incremental re-use keyed on source/callee-summary change
  (research.md #6), and a reported (never silent) give-up path (`contracts/coverage-gap-output.md`)
  are all concretely specified, not deferred.
- **VI**: reinforced — PASS. `data-model.md`'s `CodeFlowStep.function` extension and
  `quickstart.md`'s User Story 3 check make the cross-function explainability requirement testable.

No new violations introduced by design. Gate: **PASS**, ready for `/speckit-tasks`.

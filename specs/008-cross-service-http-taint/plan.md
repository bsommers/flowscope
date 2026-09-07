# Implementation Plan: Cross-Service Interprocedural Taint via HTTP/OpenAPI Contracts

**Branch**: `008-cross-service-http-taint` | **Date**: 2026-09-06 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `/specs/008-cross-service-http-taint/spec.md`

## Summary

Extends Phase 4's multi-root Naming Environment across a genuinely new kind of boundary — two
independently developed, independently scanned services, linked by a real OpenAPI contract rather
than by any shared package structure. This is the first of two Phase 5 increments (split during
planning to de-risk): unlike gRPC/`.proto` (deferred to `specs/009-cross-service-grpc-taint`,
which needs new class/method IR support and a new grammar dependency), HTTP/OpenAPI needs exactly
one narrow, additive IR extension — recognizing a function's decorators (`DecoratorIr`,
research.md #3) — and zero new dependencies (OpenAPI is plain JSON/YAML, deserialized with
`serde_json`/`serde_yaml`, both already present). A Service, for this increment, is exactly one
Phase 4 Package Root (research.md #1) — no new grouping concept, one new CLI flag (`--contract`,
repeatable). Every unresolved cross-service call (no contract, unmatched, or ambiguous) falls
through to Phase 1-4's existing unresolved-call default, unchanged — never a coverage gap on its
own. A scan without `--contract`, or a single-service scan, remains byte-identical to Phase 4's
own output.

## Technical Context

**Language/Version**: Rust (stable channel) — unchanged from Phase 1-4 (ADR 0002). Target *source*
language remains Python 3 (ADR 0001) for every scanned Service; this feature adds no new source
language, only one new artifact format (OpenAPI) consumed as linkage metadata, never scanned for
vulnerabilities itself.

**Primary Dependencies**: **none new**. OpenAPI parsing uses `serde_json`/`serde_yaml`, both
already present (research.md #2). `tree-sitter`, `tree-sitter-python`, `petgraph`, `serde`, `clap`
all unchanged. (Contrast with the deferred `specs/009-cross-service-grpc-taint`, which needs
`tree-sitter-proto`.)

**Storage**: unchanged in kind from Phase 2-4 — `.flowscope/summary-cache.json` (ADR 0003). No
schema change: cache keys remain file-path-qualified (Phase 3's fix); `FunctionIr`'s new
`decorators` field is cached as part of the same already-cached structure.

**Testing**: `cargo test`, extending Phase 4's suite — new integration tests for HTTP
client-to-decorated-handler detection (US1), multi-service transitive chains, cross-service
sanitizer composition (US2), per-step service attribution (US3), no-contract-is-never-a-
coverage-gap (FR-007), ambiguous/malformed/wrong-dialect contract handling, and a full re-run of
Phase 1-4's existing suites unmodified as the FR-008/FR-010 regression check. New unit tests
directly in `src/ir/parser.rs` for `DecoratorIr` parsing and in a new `src/engine/services.rs`
module for the contract-resolution rules (`contracts/service-boundary-resolution.md`).

**Target Platform**: unchanged — Linux CI runners primarily.

**Project Type**: single-project CLI tool (Option 1 structure below) — unchanged; no new crate.

**Performance Goals**: no fixed numeric SLA, unchanged stance. Contract parsing happens once per
scan invocation (parallel in kind to rule-file loading, not per-file), so its cost scales with the
number of `--contract` files, not scanned source size.

**Constraints**:
- Deterministic, reproducible output unchanged (constitution Principle III) — contract parsing and
  cross-service resolution must be pure functions of the scanned inputs and contract file
  contents, never dependent on `--contract` flag order (`contracts/
  service-boundary-resolution.md`'s Determinism note).
- Phase 1-4's existing findings and their shape MUST NOT change (FR-008; `quickstart.md`'s
  regression checks).
- The one new IR extension (`DecoratorIr`) is deliberately narrow — only a decorator's callee name
  and first plain string-literal argument are captured, no general decorator/metaprogramming
  support.
- Contract dialect scope is fixed at OpenAPI 3.x only (Clarifications) — Swagger 2.0 is treated as
  an unavailable contract, not a partial-support attempt.
- gRPC/`.proto` support is out of scope for this feature entirely (see spec.md's Input section) —
  not merely deferred ambiguously, but tracked as its own separate spec.

**Scale/Scope**: same 9 CWE classes and Python frontend as Phase 1-4 (no new rule class or
language). Analysis scope extends from same-workspace, multi-package chains (Phase 4) to
cross-service chains of any depth (FR-001) among Services (Package Roots) included in one
invocation, linked by `--contract` files also given to that invocation.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-checked after Phase 1 design below.*

| Principle | Status | Notes |
|---|---|---|
| I. Language-Agnostic Semantic Architecture | PASS — with one new, narrow IR extension | `DecoratorIr` (`data-model.md`) is a genuinely new, additive field on `FunctionIr` — scoped narrowly to a decorator's own name and first string literal (research.md #3), not general decorator/metaprogramming semantics. Much smaller in scope than the deferred gRPC increment's class/method work. |
| II. Language Selection by Fitness, Not Default | PASS | No new dependency at all (research.md #2, #7) — OpenAPI parsing reuses already-present `serde_json`/`serde_yaml`. No new component/implementation-language decision point; no ADR needed. |
| III. Deterministic, Symbolic Core (NON-NEGOTIABLE) | PASS | No LLM/probabilistic component. Contract parsing and cross-service resolution are pure functions of parsed inputs and contract file contents (`contracts/service-boundary-resolution.md`'s Determinism note); HTTP-call-to-endpoint matching is a fixed textual match, never inferred from runtime routing behavior (research.md #4). |
| IV. Anti-Overfitting Evaluation Discipline | PASS (with a disclosed corpus gap, mirroring Phase 3/4) | No new sanitizer/source/sink pattern is added — this feature composes Phase 1's existing rules across a new boundary. research.md #8 discloses that `bsommers/synth` has no multi-service/OpenAPI fixtures at all, so SC-001/SC-002 need entirely new purpose-built samples — consistent, not a gap in the discipline. |
| V. Incremental, Compositional Scalability | PASS (extends the mechanism further) | Directly extends Principle V's compositional-summary language across a service boundary — the same `FunctionSummary` mechanism, reaching further via a new resolution path (research.md #5) built on Phase 4's already-proven multi-root search algorithm, not a new one. |
| VI. Native Taxonomy & Explainability | PASS | Cross-service findings keep the same CWE-tagged `ruleId` contract unchanged; per-step service identification reuses Phase 4's existing `package` label mechanism outright (research.md #6) — zero new output surface needed beyond what Phase 4 already shipped. |

**No new violations requiring a Principle II ADR.** The one new IR extension is narrow, justified,
and documented in Complexity Tracking below — the smallest possible surface for this increment's
own acceptance scenarios, deliberately smaller than the deferred gRPC increment.

## Project Structure

### Documentation (this feature)

```text
specs/008-cross-service-http-taint/
├── plan.md                # This file (/speckit-plan command output)
├── research.md            # Phase 0 output (/speckit-plan command)
├── data-model.md           # Phase 1 output (/speckit-plan command)
├── quickstart.md           # Phase 1 output (/speckit-plan command)
├── contracts/               # Phase 1 output (/speckit-plan command)
│   ├── service-boundary-resolution.md
│   └── cli-interface-addendum.md
└── tasks.md                 # Phase 2 output (/speckit-tasks command - NOT created by /speckit-plan)
```

No new ADRs — see Constitution Check (Principle II). `decisions/0001`-`0004` continue to govern
unchanged.

### Source Code (repository root)

```text
src/
├── ir/
│   ├── mod.rs                 # extended: FunctionIr.decorators: Vec<DecoratorIr> (data-model.md)
│   └── parser.rs               # extended: parse a function definition's `decorator` nodes
│                              # (research.md #3) — no other class/decorator support added
├── contracts/                  # NEW module: parses OpenAPI (serde) files into an API Contract
│   │                          # (data-model.md, research.md #2) — never touches the per-file IR
│   ├── mod.rs
│   └── openapi.rs
├── engine/
│   ├── services.rs              # NEW: recognizes outbound-HTTP-call Cross-Service Call Sites
│   │                          # (research.md #4), resolves them against parsed contracts using
│   │                          # Phase 4's multi-root search discipline (contracts/
│   │                          # service-boundary-resolution.md)
│   ├── naming.rs                # extended: one additional resolution path consulted for a
│   │                          # recognized Cross-Service Call Site, after Phase 4's existing
│   │                          # package-boundary resolution (research.md #5)
│   ├── model.rs                  # unchanged — CodeFlowStep.package (Phase 4) already covers
│   │                          # per-step service identification (research.md #6)
│   └── propagate.rs              # extended: consults engine::services alongside the naming
│                              # environment when resolving a call target
└── cli/
    └── mod.rs                   # extended: new `--contract` flag (repeatable), parses each via
                                # engine::contracts, passes the parsed set into the analysis pass
                                # alongside the existing Package Root list

tests/
├── contract/               # + service-boundary resolution shape tests, contract-dialect-scope
│                          # rejection test (Swagger 2.0 treated as unavailable)
├── integration/           # + HTTP US1/US2/US3 fixtures, no-contract-is-not-a-coverage-gap,
│                          # ambiguous-contract-match, malformed-contract-file, single-service
│                          # regression (quickstart.md)
└── fixtures/crossservice/  # NEW: multi-service fixture sets, OpenAPI contract files this phase
                          # needs (no existing synth or Phase 1-4 fixture has any — research.md #8)
```

**Structure Decision**: extends Phase 1-4's single-project CLI (Option 1) — no new crate. Two new
modules are added, each owning a distinct concern: `src/contracts/` owns "what does this OpenAPI
file say" (pure parsing, no engine knowledge), and `src/engine/services.rs` owns "which call sites
in scanned code are HTTP boundary calls, and how do they resolve against parsed contracts" (pure
engine logic, no format-parsing knowledge) — `engine::naming` and `engine::propagate` are
extended, not rewritten, consistent with Phase 4's own Structure Decision precedent of keeping the
naming-resolution seam isolated from composition logic. `src/contracts/` is deliberately shaped so
`specs/009-cross-service-grpc-taint` can add `src/contracts/grpc.rs` alongside `openapi.rs` later
without restructuring this feature's own work.

## Complexity Tracking

*One entry — smaller than it would have been for the original combined draft, and smaller than
the deferred gRPC increment will need.*

| Complexity | Why Needed | Simpler Alternative Rejected Because |
|---|---|---|
| One new, narrow IR extension (`DecoratorIr`) | HTTP route handlers are conventionally identified by a decorator whose first argument is the route path — User Story 1 is structurally impossible to detect without recognizing this real code shape; verified directly that it doesn't exist in the IR today before proposing this. | General decorator/metaprogramming support — rejected as more scope than any acceptance scenario needs; capturing only a decorator's callee name and first string literal is the minimum addition. |

## Post-Design Constitution Re-Check

Re-evaluated after Phase 1 design (`data-model.md`, `contracts/`, `quickstart.md`):

- **I**: unchanged — PASS with the same justified exception noted pre-design. `data-model.md`
  confirms the IR extension stayed narrow through design (no attribute tracking, no
  keyword-argument parsing, no general decorator semantics crept in).
- **II**: unchanged — PASS. No component was introduced during design lacking an ADR; no new
  dependency at all.
- **III**: reinforced — PASS. `contracts/service-boundary-resolution.md`'s explicit Determinism
  note and Rule 4's unresolved-default fallback make Principle III concretely testable for every
  new resolution path this feature adds.
- **IV**: unchanged — PASS. No new detection-logic pattern added; the disclosed corpus gap
  (research.md #8) is handled honestly, consistent with Phase 3/4's own precedent.
- **V**: reinforced — PASS. `data-model.md`'s Cross-Service Call Site and extended Naming
  Environment are exactly BETTER_SCANNER.md §5.7's Phase 5 goal, made concrete and testable, built
  on Phase 4's already-proven resolution algorithm rather than a new one.
- **VI**: reinforced — PASS. Reusing Phase 4's `CodeFlowStep.package` outright (research.md #6)
  means this feature adds zero new output surface while still satisfying FR-009's explainability
  requirement.

No new violations introduced by design beyond what Complexity Tracking already discloses and
justifies. Gate: **PASS**, ready for `/speckit-tasks`.

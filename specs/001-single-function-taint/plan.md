# Implementation Plan: Single-Function Taint Detection

**Branch**: `001-single-function-taint` | **Date**: 2026-09-03 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `/specs/001-single-function-taint/spec.md`

## Summary

Build a Rust CLI (ADR 0002) that parses Python source (ADR 0001) into a shared AST+CFG+DFG
intermediate representation (constitution Principle I), runs deterministic intraprocedural
source→sink taint propagation against a hand-authored, CWE-tagged rule set covering 9 in-scope
vulnerability classes (research.md §2), and emits results as SARIF v2.1.0 with populated
`codeFlows` and native CWE `ruleId`s (constitution Principle VI). This directly fixes the
already-validated-code false-positive class documented in BETTER_SCANNER.md §1.2, without
requiring any downstream remapping step for SARIF consumers.

## Technical Context

**Language/Version**: Rust (stable channel) — implementation language of taintscope itself
(ADR 0002). Target *source* language being analyzed is Python 3 (ADR 0001) — these are
deliberately different axes; see research.md §1 and §3.

**Primary Dependencies**: `tree-sitter` + `tree-sitter-python` (parsing, research.md §4),
`petgraph` (CFG/DFG graph representation, research.md §5), `serde`/`serde_json` (SARIF JSON,
research.md §6), `clap` (CLI argument parsing).

**Storage**: N/A. Detection rules load from an in-repo declarative rule file
(`contracts/detection-rule-schema.md`) at process start; no persistent scan history is kept
(spec Assumptions).

**Testing**: `cargo test` — unit tests per taint-engine component, plus fixture-based tests
running the built binary against `bsommers/synth`'s paired vulnerable/negative Python samples for
each of the 9 in-scope CWEs (quickstart.md), and a SARIF-schema-validation test on sample output.

**Target Platform**: Linux CI runners primarily; no OS-specific dependency, so macOS/Windows
builds are expected to work but are not a Phase 1 acceptance requirement.

**Project Type**: single-project CLI tool (Option 1 structure below).

**Performance Goals**: no fixed numeric SLA for Phase 1 (research.md §9) — wall-clock/memory
scaling is measured and tracked per constitution's Development Workflow & Quality Gates section
rather than assumed in advance.

**Constraints**:
- Deterministic, reproducible output (constitution Principle III; contracts/cli-interface.md's
  determinism contract).
- SARIF v2.1.0 only, with native CWE `ruleId`s and populated `codeFlows` (Principle VI).
- MUST NOT vendor or modify the `bsommers/synth` corpus or its scoring logic; consumed as an
  external, pinned-commit dependency only (Technology & Tooling Constraints).
- The tool's own releases MUST follow semantic versioning (research.md §7) — this session's
  explicit planning requirement, independent of the constitution's own semver policy for
  governance-document amendments.

**Scale/Scope**: single target source language (Python) for Phase 1; 9 CWE classes
(research.md §2); intraprocedural (single-function) data flows only (FR-011) — no
cross-function, cross-file, or cross-module analysis in this feature (later roadmap phases).

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-checked after Phase 1 design below.*

| Principle | Status | Notes |
|---|---|---|
| I. Language-Agnostic Semantic Architecture | PASS | `tree-sitter`-based frontend adapter produces a shared AST+CFG+DFG IR (research.md §4-5); taint engine operates on the IR, not on Python-specific structures directly, so a second frontend (Go/Java) is additive in a later phase. |
| II. Language Selection by Fitness, Not Default | PASS | ADR 0001 (target source language) and ADR 0002 (implementation language) both written before any implementation, each scoring ≥2 candidates against the four required criteria. |
| III. Deterministic, Symbolic Core (NON-NEGOTIABLE) | PASS | No LLM or probabilistic component in the reachability decision (FR-010); Rust's exhaustive `match` over taint-state/CPG enums chosen specifically to protect this guarantee (ADR 0002). Determinism is a first-class contract item (contracts/cli-interface.md). |
| IV. Anti-Overfitting Evaluation Discipline | PASS (with deferred item) | synth corpus used only as a smoke test (research.md §8), never as the completion metric; SC-002 explicitly defers the real numeric bar to a dedicated evaluation-methodology feature against a held-out set, rather than inventing a number now — this is the correct application of the principle, not a gap. |
| V. Incremental, Compositional Scalability | PASS (scoped) | Phase 1 is intentionally intraprocedural only (FR-011) — function summaries and incremental re-analysis are Phase 2's mechanism, not required here. Rust/petgraph chosen specifically so this phase's IR doesn't need to be rebuilt when summaries are added later (ADR 0002). |
| VI. Native Taxonomy & Explainability | PASS | Every rule and finding is CWE-tagged from authoring time (contracts/detection-rule-schema.md); `codeFlows` populated with the full path, not just the sink (contracts/cli-interface.md). |

**Phase-gating note** (Development Workflow & Quality Gates): Phase 0 ("baseline pattern parity")
has no detection-logic content distinct from Phase 1's own build; research.md §8 documents how
this feature's smoke test against the synth corpus concurrently satisfies Phase 0's sanity-floor
intent rather than requiring a separate shipped feature for it.

## Project Structure

### Documentation (this feature)

```text
specs/001-single-function-taint/
├── plan.md              # This file (/speckit-plan command output)
├── research.md          # Phase 0 output (/speckit-plan command)
├── data-model.md        # Phase 1 output (/speckit-plan command)
├── quickstart.md        # Phase 1 output (/speckit-plan command)
├── contracts/           # Phase 1 output (/speckit-plan command)
│   ├── cli-interface.md
│   └── detection-rule-schema.md
└── tasks.md             # Phase 2 output (/speckit-tasks command - NOT created by /speckit-plan)
```

Governing ADRs (constitution Principle II) live outside the feature directory, at the repo root,
per the constitution's Technology & Tooling Constraints:

```text
decisions/
├── 0001-phase1-target-source-language.md
└── 0002-implementation-language.md
```

### Source Code (repository root)

```text
src/
├── ir/            # tree-sitter adapter -> shared AST+CFG+DFG IR (Principle I)
├── rules/         # DetectionRule loader + validator (contracts/detection-rule-schema.md)
├── engine/        # intraprocedural taint propagation (source/propagator/sanitizer/sink)
├── sarif/         # typed SARIF v2.1.0 model + serialization (research.md #6)
└── cli/           # argument parsing, exit-code handling (contracts/cli-interface.md)

rules/
└── python/        # the 9-CWE Phase 1 rule set, one file per CWE (tasks.md's parallelism note)
    ├── cwe-020.yaml
    ├── cwe-022.yaml
    ├── cwe-078.yaml
    ├── cwe-079.yaml
    ├── cwe-089.yaml
    ├── cwe-094.yaml
    ├── cwe-434.yaml
    ├── cwe-502.yaml
    └── cwe-918.yaml   # loader (src/rules/loader.rs) reads every file in this directory
                       # (contracts/detection-rule-schema.md's schema is unchanged by the split)

tests/
├── contract/      # SARIF-schema validation, CLI exit-code/flag contract tests
├── integration/   # end-to-end runs against synth's paired vulnerable/negative Python samples
└── unit/          # per-module tests (ir, rules, engine, sarif)
```

**Structure Decision**: single-project CLI (Option 1) — no separate frontend/backend or
multi-package split is warranted for a single-binary, single-target-language Phase 1 scope. The
`src/ir`, `src/engine`, `src/sarif`, and `src/cli` module boundaries mirror the four Constitution
Check gate areas (I, III, V, VI respectively) so a future ADR splitting one of them into its own
crate (e.g., if a second frontend's fitness profile diverges) has a clean seam to split along.

## Complexity Tracking

*No entries — Constitution Check reports no unjustified violations. The one notable design
choice with real cost (Rust over Python for faster initial contribution velocity) is justified in
ADR 0002 against Principles III and V, not listed here, since it is a language-selection decision
Principle II explicitly requires and governs via its own ADR process, not an ad hoc complexity
trade-off.*

## Post-Design Constitution Re-Check

Re-evaluated after Phase 1 design (data-model.md, contracts/, quickstart.md):

- **I**: unchanged — PASS. `data-model.md`'s entities (DetectionRule, Finding, ScanRun, ScanError)
  are all IR-shaped, not Python-syntax-shaped.
- **II**: unchanged — PASS. No new component introduced during design that lacks an ADR.
- **III**: reinforced — PASS. `contracts/cli-interface.md`'s determinism contract and
  `data-model.md`'s validation rule ("two ScanRuns over identical inputs MUST produce identical
  findings") make Principle III testable, not just aspirational.
- **IV**: unchanged — PASS (deferred item unchanged; still correctly deferred, not skipped).
- **V**: unchanged — PASS. `data-model.md`'s "Out of scope" section explicitly excludes function
  summaries and naming-environment concepts, confirming Phase 1 didn't scope-creep into Phase 2/3
  territory during design.
- **VI**: reinforced — PASS. `contracts/cli-interface.md`'s worked SARIF example and
  `contracts/detection-rule-schema.md`'s `cwe_id` validation rule make the native-taxonomy
  requirement concrete and testable.

No new violations introduced by design. Gate: **PASS**, ready for `/speckit-tasks`.

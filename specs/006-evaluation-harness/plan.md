# Implementation Plan: Held-Out Evaluation Harness

**Branch**: `006-evaluation-harness` | **Date**: 2026-09-05 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `/specs/006-evaluation-harness/spec.md`

## Summary

Builds the primary evaluation tool constitution Principle IV and BETTER_SCANNER.md §6 already
require but that has never existed: a standalone Python component (`eval/`, ADR 0004) that
ingests a held-out, real-world CVE-derived dataset (CVEfixes primary, DiverseVul/PrimeVul
supplements) as whole pre-fix/post-fix Python files rather than isolated snippets (research.md
#3, so it exercises Phase 1-3's detection depth today and Phase 4-5's later without modification),
runs the already-built flowscope binary against each sample exactly as any external SARIF consumer
would, classifies every sample into one of six outcomes (research.md #6, `contracts/
sample-outcome-classification.md`), and reports precision/recall/F1, a distinct safe-code
false-positive rate, and wall-clock/memory scaling with automatic regression flagging against a
committed baseline report (`eval/results/`, research.md #8-9). Never writes to flowscope's own
detection-logic source (research.md #10), keeping FR-011's anti-overfitting guarantee structural,
not just documented.

## Technical Context

**Language/Version**: Python 3, new to this repository — a deliberate, ADR-justified exception to
the existing Rust-only codebase (`decisions/0004-evaluation-harness-language.md`; constitution
Principle II). The Rust scanner core (ADR 0002) is entirely unmodified by this feature — the
harness only ever calls the already-built binary as an external subprocess.

**Primary Dependencies**: Python standard library only — `sqlite3` (CVEfixes), `json`/`csv`
(DiverseVul/PrimeVul JSON Lines and the harness's own report output), `subprocess` (invoking
flowscope), `time`/`resource` (wall-clock/memory measurement, research.md #7), `statistics`
(precision/recall/F1). No new third-party dependency for either language in the repository.

**Storage**: `eval/results/*.json` — committed Evaluation Reports (research.md #9), one file per
run, named by dataset version, flowscope build, and timestamp. No database; a report is a plain
JSON file matching `contracts/evaluation-report-schema.md`.

**Testing**: `pytest` (the standard convention for a Python component — ADR 0004's Consequences;
not itself requiring a separate ADR) exercising dataset ingestion, sample-outcome classification,
and metrics computation against small synthetic fixtures the harness's own test suite constructs —
never against a real CVEfixes/DiverseVul/PrimeVul download (research.md #10), so `eval/`'s tests
run in CI with no external dataset dependency, mirroring how flowscope's own Rust tests use
hand-written fixtures rather than needing `bsommers/synth` itself for most of them.

**Target Platform**: Linux primarily (matches Phase 1-3's own stated CI target); the memory
measurement mechanism (research.md #7) uses standard POSIX resource-usage accounting.

**Project Type**: a second, independent single-project component (`eval/`) alongside the existing
Rust CLI tool (`src/`) — not a modification to flowscope's own project structure. See Project
Structure below for the "Option 1 + sibling component" shape this produces.

**Performance Goals**: no fixed numeric SLA for the harness itself — same stance as every prior
phase's plan. The harness's own runtime is dominated by however many flowscope subprocess
invocations a given evaluation run makes; scaling *of flowscope*, not of the harness, is the
metric this feature exists to track (research.md #8).

**Constraints**:
- The held-out dataset is never vendored into the repository (FR-007; research.md #2) — only
  small, dataset-content-free Evaluation Reports are committed (research.md #9).
- The harness must remain runnable, unmodified, against any future flowscope build (FR-006,
  SC-004) — enforced by depending only on flowscope's existing external CLI/SARIF contract, never
  its internals.
- No code path in `eval/` may write to `rules/python/` or any other flowscope detection-logic
  source (FR-011; research.md #10).
- Two reports are only ever presented as comparable when their `dataset.version` fields match
  (FR-008).

**Scale/Scope**: scores flowscope's current 9 CWE rule classes (enumerated dynamically from
`rules/python/`, research.md #6) against whatever slice of the chosen dataset(s) the caller
supplies — no fixed sample-count requirement. Adds no new source language or CWE class to
flowscope itself.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-checked after Phase 1 design below.*

| Principle | Status | Notes |
|---|---|---|
| I. Language-Agnostic Semantic Architecture | PASS | The harness never touches flowscope's shared IR — it consumes flowscope's existing external SARIF output exactly as any other downstream tool would (`contracts/harness-cli-interface.md`), the same "no new coupling to internals" shape `specs/002-capec-attack-annotation`'s own design already assumes for finding-annotation tooling. |
| II. Language Selection by Fitness, Not Default | PASS | New component (`eval/`) gets its own ADR (`decisions/0004-evaluation-harness-language.md`) scoring Python against Rust across all four required criteria, naming and justifying the rejected alternative in writing, exactly as the principle requires. |
| III. Deterministic, Symbolic Core (NON-NEGOTIABLE) | PASS | The harness introduces no component into flowscope's own source-to-sink reachability decision — that engine is entirely unmodified by this feature. The harness's own accuracy-metric computation is itself required to be deterministic for a fixed (build, dataset version) pair (spec Acceptance Scenario 1.4, `contracts/harness-cli-interface.md`'s Determinism section) — reinforcing Principle III's spirit for the one new computation this feature adds, even though that computation sits outside the principle's literal "core reachability decision" scope. |
| IV. Anti-Overfitting Evaluation Discipline | PASS — this feature **is** the mechanism the principle requires and that has been missing since Phase 1 shipped. FR-011 and research.md #10 make the "never tuned by looking at held-out answers" rule structural (no write path exists), not only a documented promise. |
| V. Incremental, Compositional Scalability | PASS | No change to the engine's summary computation. User Story 3/FR-004-005 directly operationalize the constitution's own Development Workflow line ("wall-clock/memory scaling... a regression is itself a reportable finding") into a concrete, automated check for the first time. |
| VI. Native Taxonomy & Explainability | PASS | Sample-outcome matching (`contracts/sample-outcome-classification.md`) keys entirely off flowscope's existing CWE-tagged `ruleId` and the `sink:`-prefixed code-flow step convention — no new remapping layer, directly reusing the taxonomy-native design Principle VI already mandates. |

**No new violations.** The one genuinely new piece of complexity — a second implementation
language in the repository — is exactly what Principle II's ADR process exists to gate, and is
justified in writing (`decisions/0004-evaluation-harness-language.md`), not introduced by default.

## Project Structure

### Documentation (this feature)

```text
specs/006-evaluation-harness/
├── plan.md              # This file (/speckit-plan command output)
├── research.md          # Phase 0 output (/speckit-plan command)
├── data-model.md         # Phase 1 output (/speckit-plan command)
├── quickstart.md         # Phase 1 output (/speckit-plan command)
├── contracts/            # Phase 1 output (/speckit-plan command)
│   ├── harness-cli-interface.md
│   ├── sample-outcome-classification.md
│   └── evaluation-report-schema.md
└── tasks.md              # Phase 2 output (/speckit-tasks command - NOT created by /speckit-plan)
```

New ADR: `decisions/0004-evaluation-harness-language.md` — see Constitution Check (Principle II).
`decisions/0001`-`0003` are unaffected and continue to govern the Rust scanner core unchanged.

### Source Code (repository root)

```text
eval/                          # NEW: the harness, entirely separate from src/ (ADR 0004)
├── harness.py                 # CLI entrypoint (contracts/harness-cli-interface.md): `run` command
├── ingest/
│   ├── cvefixes.py            # SQLite extraction: pre/post-fix whole-file pairs (research.md #3-4)
│   ├── diversevul.py          # JSON Lines extraction (research.md #4)
│   └── primevul.py            # JSON Lines extraction (research.md #4)
├── coverage.py                # reads rules/python/cwe-*.yaml to enumerate covered CWEs (research.md #6)
├── classify.py                # sample-outcome classification (contracts/sample-outcome-classification.md)
├── metrics.py                 # precision/recall/F1, safe-code false-positive rate (data-model.md)
├── scaling.py                 # size bucketing, wall-clock/memory measurement, regression detection
│                               # against a baseline report (research.md #7-8)
├── report.py                  # serializes an Evaluation Report (contracts/evaluation-report-schema.md)
└── tests/                     # pytest (ADR 0004's Consequences); synthetic fixtures only,
                                # no real dataset dependency (research.md #10)

eval/results/                  # NEW: committed Evaluation Reports (research.md #9) — no dataset
                                # content, summary metrics only

# src/, tests/, rules/, decisions/ (existing) are read by eval/ but not modified by this feature —
# no changes to the Rust scanner core.
```

**Structure Decision**: `eval/` is a sibling top-level component to `src/`, not a module inside the
existing Rust crate — the direct consequence of ADR 0004's language decision. It has its own
dependency footprint (Python stdlib only), its own test suite (`pytest`, isolated from `cargo
test`), and its own committed output directory (`eval/results/`). This keeps flowscope's Rust
crate (`Cargo.toml`, `src/`) completely unmodified by this feature — the harness is downstream
tooling, not a scanner-core capability, matching how `specs/002-capec-attack-annotation` and
`specs/003-ai-remediation-coordinator` are already understood as separate, non-blocking downstream
consumers of flowscope's existing output rather than changes to the core engine.

## Complexity Tracking

*No entries requiring justification beyond the ADR itself — Constitution Check reports no
unjustified violations. The one new piece of complexity (a second implementation language) is
exactly the kind of choice Principle II's ADR process exists to require in writing, and
`decisions/0004-evaluation-harness-language.md` does so; it is not complexity introduced without
justification.*

## Post-Design Constitution Re-Check

Re-evaluated after Phase 1 design (`data-model.md`, `contracts/`, `quickstart.md`):

- **I**: unchanged — PASS. Every Phase 1 artifact (data-model.md's entities, all three contracts)
  confirms the harness reads flowscope's existing external output only; nothing here touches or
  depends on the shared IR.
- **II**: unchanged — PASS. `decisions/0004-evaluation-harness-language.md` fully covers the one
  new component this feature introduces; no further component/language decision arose during
  design.
- **III**: reinforced — PASS. `contracts/harness-cli-interface.md`'s explicit Determinism section
  makes the harness's own reproducibility concretely testable, without claiming any change to
  Principle III's literal scope (the engine's reachability decision, untouched).
- **IV**: reinforced — PASS. `contracts/sample-outcome-classification.md` and `data-model.md`'s
  Evaluation Metrics make BETTER_SCANNER.md §6's requirements concretely computable for the first
  time since Phase 1 shipped; research.md #10 and this plan's Constraints section keep FR-011
  structural.
- **V**: reinforced — PASS. `contracts/evaluation-report-schema.md`'s `scaling`/`regression` fields
  make the constitution's own "scaling regression is a reportable finding" line a concrete,
  automatically-checked artifact rather than a stated intention.
- **VI**: reinforced — PASS. `contracts/sample-outcome-classification.md`'s matching rule is
  defined entirely in terms of flowscope's existing `ruleId`/code-flow `sink:` conventions —
  design surfaced no need for any new taxonomy or remapping layer.

No new violations introduced by design. Gate: **PASS**, ready for `/speckit-tasks`.

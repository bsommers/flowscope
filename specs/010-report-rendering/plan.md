# Implementation Plan: Human-Readable Report Rendering — Flow Diagrams and Markdown Reports

**Branch**: `010-report-rendering` | **Date**: 2026-09-07 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `/specs/010-report-rendering/spec.md`

## Summary

Adds `--format markdown` as an explicit, opt-in alternative to the existing (and still default)
`--format sarif` — a new `src/report/` module, sibling to `src/sarif/`, renders the exact same
`ScanRun`/`Finding`/`CodeFlowStep` model SARIF serialization already reads, so both output formats
are guaranteed consistent by construction, never by independently re-deriving anything (research.md
#2-3). Each finding's path renders as two diagram forms sharing one data source — an ASCII
vertical box-and-arrow chain (readable with zero rendering support) and a Mermaid `flowchart TD`
block (renders natively in GitHub and this project's own tooling) — both embedded in the Markdown
report. A new `flowscope diagram` subcommand (User Story 3) is the one deliberate exception to
"never round-trip through SARIF": it reads a *previously produced* SARIF file specifically because
that is the natural interchange point for embedding one finding's diagram into another tool or
document after a scan already ran. Zero new fields on any existing model, zero new dependency, and
SARIF output is provably unaffected (FR-013) — this is purely an additive rendering layer over
data flowscope already produces.

## Technical Context

**Language/Version**: Rust (stable channel) — unchanged from Phase 1-5 (ADR 0002). No source
language or detection-logic change of any kind — this feature never touches `src/ir/` or
`src/engine/{naming,propagate,summary,services}.rs`.

**Primary Dependencies**: **none new**. `src/report/`'s primary Markdown/diagram path is pure
string-building over the already-in-memory `ScanRun`. The one exception — `flowscope diagram`'s
SARIF-parsing entry point (User Story 3) — uses `serde_json`, already a dependency (SARIF output
itself). `clap` (already a dependency) gains one new subcommand variant.

**Storage**: none. This feature reads already-computed in-memory data or a previously-written
SARIF file on disk; it persists nothing new of its own.

**Testing**: `cargo test`, extending Phase 1-5's suite — unit tests for `render_ascii`/
`render_mermaid` against a range of `CodeFlowStep` counts (the minimum two-step case through a
multi-service Phase 5 chain), a unit test proving the ASCII and Mermaid renderers agree on step
count/order/content for the same input (`contracts/diagram-format.md`'s core guarantee, verified
directly rather than only argued), escaping unit tests (`escape_markdown`/`escape_mermaid_label`
against pipe/backtick/angle-bracket/quote inputs), and integration tests for `--format markdown`
end-to-end (including the zero-findings and coverage-gap cases) and for the `flowscope diagram`
subcommand (including the unknown-selector error case), plus a byte-identical regression check
that `--format sarif` and the unset default are unaffected (FR-013).

**Target Platform**: unchanged — Linux CI runners primarily.

**Project Type**: single-project CLI tool (Option 1 structure below) — unchanged; no new crate.

**Performance Goals**: no fixed numeric SLA, unchanged stance. Rendering cost scales with the
number of findings and their path lengths, not scan input size — negligible next to the scan
itself.

**Constraints**:
- SARIF output (`--format sarif`, the default) MUST be byte-for-byte unaffected by this feature's
  existence (FR-013; constitution Principle VI's mandate continues to describe it exactly as
  before).
- The ASCII diagram, the Mermaid diagram, and the finding's own underlying path MUST always show
  the identical step sequence — guaranteed by construction (one shared data source, research.md
  #3), verified by a dedicated test, not merely asserted.
- A finding's own free-text message MUST be escaped appropriately for each output context
  (Markdown body text, a Mermaid node label) before interpolation — never raw (FR-012).
- `flowscope diagram`'s standalone output MUST be byte-for-byte identical to what the same finding
  would render as within the full Markdown report (SC-005).

**Scale/Scope**: renders whatever `ScanRun` any active detection phase (1-5, whichever are
in use for a given scan) already produces — no new detection logic, no new CWE class, no new
source language.

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-checked after Phase 1 design below.*

| Principle | Status | Notes |
|---|---|---|
| I. Language-Agnostic Semantic Architecture | PASS | No IR change of any kind — this feature reads `engine::model` output only, never `src/ir/`. |
| II. Language Selection by Fitness, Not Default | PASS | No new component/implementation-language decision — pure Rust extension of the already-decided engine (ADR 0002), zero new dependencies (research.md #9). |
| III. Deterministic, Symbolic Core (NON-NEGOTIABLE) | PASS | No LLM/probabilistic component; rendering is a pure function of an already-deterministic `ScanRun` (`contracts/markdown-report-shape.md`'s Determinism section) — this feature cannot introduce non-determinism since it computes no new facts, only formats existing ones. |
| IV. Anti-Overfitting Evaluation Discipline | PASS (not applicable) | No detection logic, no sanitizer/source/sink pattern — this feature is entirely downstream of detection, like `specs/002`/`003`. |
| V. Incremental, Compositional Scalability | PASS (not applicable) | No change to summary computation or call-graph composition. |
| VI. Native Taxonomy & Explainability | PASS — reinforced | SARIF remains the required, canonical, unchanged output (research.md #10); this feature strictly *extends* explainability (Principle VI's own rationale: "explainability is a first-class output requirement") with a second, human-readable rendering of the same already-CWE-tagged, already-path-complete data — never a competing or divergent representation. |

**No new violations, no new ADR.** This is the first feature this session whose Constitution
Check has no principle requiring a justified exception at all — a pure, strictly additive
rendering layer with no detection-logic or IR surface.

## Project Structure

### Documentation (this feature)

```text
specs/010-report-rendering/
├── plan.md                  # This file (/speckit-plan command output)
├── research.md              # Phase 0 output (/speckit-plan command)
├── data-model.md             # Phase 1 output (/speckit-plan command)
├── quickstart.md             # Phase 1 output (/speckit-plan command)
├── contracts/                 # Phase 1 output (/speckit-plan command)
│   ├── markdown-report-shape.md
│   └── diagram-format.md
└── tasks.md                   # Phase 2 output (/speckit-tasks command - NOT created by /speckit-plan)
```

No new ADRs — see Constitution Check (Principle II). `decisions/0001`-`0004` continue to govern
unchanged.

### Source Code (repository root)

```text
src/
├── cli/
│   ├── args.rs                 # extended: `format` accepts "markdown" alongside "sarif"; a new
│   │                          # `Command::Diagram { input, finding, format }` subcommand variant
│   │                          # (User Story 3, research.md #6)
│   └── mod.rs                   # extended: branches on `format` after the existing scan pipeline
│                              # completes, calling `report::render_markdown` instead of
│                              # `sarif::to_sarif`+`to_json_string`; new `run_diagram()` entry
│                              # point for the `diagram` subcommand
├── report/                     # NEW module, sibling to src/sarif/
│   ├── mod.rs                   # render_markdown(run, rules, roots) -> String
│   │                          # (contracts/markdown-report-shape.md)
│   ├── diagram.rs                # render_ascii(&[CodeFlowStep]) / render_mermaid(&[CodeFlowStep])
│   │                          # (contracts/diagram-format.md, research.md #3-5); also the SARIF-
│   │                          # parsing path for the standalone `diagram` subcommand
│   │                          # (research.md #6)
│   └── escape.rs                 # escape_markdown / escape_mermaid_label (research.md #8)
└── engine/, ir/, rules/, sarif/  # UNCHANGED — this feature reads engine::model, never modifies it

tests/
├── contract/                # + markdown-report-shape tests, diagram-format tests (ASCII/Mermaid
│                          # agreement, escaping)
└── integration/              # + --format markdown end-to-end (findings, zero-findings,
                            # coverage-gap, --output), flowscope diagram subcommand (including
                            # the unknown-selector error case), SARIF-output-unaffected regression
```

**Structure Decision**: `src/report/` is a new, self-contained module — never imported by
`src/engine/` or `src/ir/` (a one-way dependency: `report` reads `engine::model`, never the
reverse), keeping this feature's own Constitution Check trivially true (no detection-logic
surface to even risk touching). `report::diagram` is deliberately its own file, not folded into
`report::mod`, since it has two genuinely different callers (the primary `ScanRun`-driven path and
the standalone SARIF-driven path, research.md #6) sharing only the rendering functions themselves,
not the surrounding report-assembly logic.

## Complexity Tracking

*No entries — Constitution Check reports no violations requiring justification. This is a pure
rendering feature with no new IR, no new detection logic, and no new dependency.*

## Post-Design Constitution Re-Check

Re-evaluated after Phase 1 design (`data-model.md`, `contracts/`, `quickstart.md`):

- **I**: unchanged — PASS. `data-model.md` confirms zero new fields on any existing model.
- **II**: unchanged — PASS. No new dependency surfaced during design.
- **III**: reinforced — PASS. `contracts/markdown-report-shape.md`'s explicit Determinism section
  and `contracts/diagram-format.md`'s byte-for-byte SC-005 requirement make Principle III
  concretely testable for this feature's own output.
- **IV**: unchanged — not applicable, confirmed during design (no detection-logic surface
  appeared).
- **V**: unchanged — not applicable, confirmed during design.
- **VI**: reinforced — PASS. `contracts/markdown-report-shape.md` and `contracts/diagram-format.md`
  make "a second, human-readable rendering of the same CWE-tagged, path-complete data" concretely
  testable, not just descriptive — a direct, positive instantiation of Principle VI's own stated
  rationale.

No new violations introduced by design. Gate: **PASS**, ready for `/speckit-tasks` — to be
generated and picked up once Phase 5 (`specs/008-cross-service-http-taint`) ships, per this
feature's own settled prioritization (spec.md's Input section).

<!--
Sync Impact Report
- Version change: 1.0.0 → 1.1.0
- Modified principles: none (I-VI unchanged)
- Added principles: none
- Added sections: none (Development Workflow & Quality Gates extended in place)
- Modified sections:
    Development Workflow & Quality Gates — added two workflow preferences: parallel AI-agent
    dispatch for independent, non-conflicting tasks; committing all /speckit-plan artifacts to
    the repo for later review or hand-off to a different AI coding agent.
- Removed sections: none
- Templates requiring follow-up: none blocking. Confirm during the next `/speckit-plan` run that
  generated plans are written to the feature's spec directory (not left in session-only state) and
  that task breakdowns flag genuinely independent work for parallel dispatch.
- Deferred placeholders: none.

Sync Impact Report (1.0.0, superseded above — retained for history)
- Version change: (none — initial ratification) → 1.0.0
- Modified principles: none (initial adoption)
- Added principles:
    I.   Language-Agnostic Semantic Architecture
    II.  Language Selection by Fitness, Not Default
    III. Deterministic, Symbolic Core (NON-NEGOTIABLE)
    IV.  Anti-Overfitting Evaluation Discipline
    V.   Incremental, Compositional Scalability
    VI.  Native Taxonomy & Explainability
- Added sections: Technology & Tooling Constraints; Development Workflow & Quality Gates; Governance
- Removed sections: none
- Deferred placeholders: none. Target implementation language(s) are intentionally left
  unfixed by this constitution — Principle II's per-component ADR process is the designated
  mechanism for that choice, per explicit project direction, not an oversight.
-->

# taintscope Constitution

## Core Principles

### I. Language-Agnostic Semantic Architecture

Every language frontend MUST parse source into a common per-file semantic intermediate
representation combining an AST, a control-flow graph, and data-flow edges — a Code Property
Graph-style model — rather than matching on raw text or a bare syntax tree. All downstream
analysis (taint propagation, function summaries, cross-file/cross-module linking) MUST operate
on this IR, not on language-specific ad hoc data structures, so the same analysis and query logic
runs unmodified across language frontends.

Rationale: the product is the analysis architecture, not any single check; a shared IR is what
lets sources/sinks/sanitizers, function summaries, and cross-file linking be written once and
reused across every supported language.

### II. Language Selection by Fitness, Not Default

The implementation language for each component (a parser frontend, the taint engine, the CLI, the
summary store, etc.) MUST be chosen by evaluating memory footprint, runtime speed, long-term
maintainability, and the candidate language's ability to precisely express the problem domain
(e.g., graph traversal, structural pattern matching, concurrent analysis) — never inherited by
default or convenience. Before implementation begins on a new component, an Architecture Decision
Record (ADR) MUST be written to `/decisions/` (e.g., `/decisions/0001-taint-engine-language.md`)
scoring at least two candidate languages against these four criteria, naming the chosen language
and explicitly justifying the rejected alternative(s) in writing. For example: if Rust offers
materially better memory safety, speed, or expressiveness than Python for a graph-heavy component,
Rust MUST be chosen and the ADR MUST say so.

Rationale: prevents the project from defaulting to one language everywhere out of habit, which
would itself be a form of the overfitting-to-convenience this project's evaluation methodology
explicitly rejects elsewhere (Principle IV).

### III. Deterministic, Symbolic Core (NON-NEGOTIABLE)

The core source-to-sink reachability decision — whether tainted data reaches a sink, and via what
path — MUST be deterministic and symbolic. Given the same input, the scanner MUST always produce
the same findings, byte-for-byte reproducible across runs. LLMs and other non-deterministic
components MUST NOT participate in the reachability decision itself. LLM usage is permitted only
in bounded, non-load-bearing roles: triaging or explaining findings the symbolic engine already
produced, or suggesting *candidate* sanitizer/business-rule patterns for explicit human review —
subject to the same held-out validation as any other detection-logic change (Principle IV) —
never auto-applied.

Rationale: mirrors the synth benchmark's own deterministic-comparison principle; a non-deterministic
reachability engine would make this project's own evaluation results irreproducible and therefore
meaningless.

### IV. Anti-Overfitting Evaluation Discipline

The synth corpus (`bsommers/synth`) MUST be treated only as an early smoke test: passing it proves
the scanner's plumbing works, not real-world recall or precision, and it MUST NOT be the metric a
detection-logic change is justified by. Primary validation MUST use a held-out, independently
sourced real-world dataset that detection logic was never tuned against — CVEfixes is preferred
for label quality; DiverseVul and PrimeVul are reasonable supplements; BigVul MUST be used only
with explicit caution, given its documented ~25% label-accuracy rate. A subset of even the synth
corpus MUST be frozen and never consulted while designing detection logic, so at least one internal
check is non-circular. No rule or summary heuristic may be added or tuned by looking at held-out
answers: a held-out false negative may motivate a new sanitizer pattern only when that pattern is
independently justified by cited real-world behavior (a CWE description, a framework's own
security documentation) — never reverse-engineered from the missed case.

Rationale: a scanner that is only good at one benchmark's corpus provides no evidence of
real-world capability, which is the entire reason this project exists as a response to
pattern-only tools' overfit performance.

### V. Incremental, Compositional Scalability

Interprocedural analysis MUST be built from per-function summaries (a pre/post specification:
given tainted parameter X, does it reach an internal sink, or does it return tainted data)
composed at call sites, following a bi-abduction-style compositional approach rather than a
monolithic whole-program points-to pass. Analysis MUST be incremental: only functions whose source
changed, or whose callees' summaries changed, are re-summarized on a re-run, so the scanner can run
in CI against a changed-file set without a full-repo recompute. Any complexity-driven "give up"
heuristic that skips analyzing a function MUST be explicit and reported as a coverage-gap finding
in its own right, never a silent skip.

Rationale: whole-program points-to analysis has a documented precision/scalability tradeoff this
project cannot absorb and still be usable in CI; compositional summaries are also the mechanism
that makes the cross-file and cross-module linking built on Principle I's shared IR tractable at
all.

### VI. Native Taxonomy & Explainability

Every rule and summary MUST be tagged with a CWE ID as its `ruleId` from the point of authorship —
never a scanner-specific code translated to CWE later by an external remapping step. All output
MUST be native SARIF v2.1.0, and every finding MUST populate `codeFlows`/`threadFlows` with the
full ordered source-to-sink path, not merely the sink's location, so a human (or an automated
harness such as synth's `tools/evaluate_scanner.py`) can see why a finding fired without
re-deriving the path.

Rationale: directly fixes the taxonomy-fragmentation and opaque-finding failure modes documented
against Semgrep, Bandit, and gosec in synth's `SCANNER_COMPARISON.md`; explainability is a
first-class output requirement, not a post-hoc reporting nicety.

## Technology & Tooling Constraints

- taintscope consumes `bsommers/synth` as an external dependency only (cloned or pinned by commit).
  It MUST NOT vendor, copy, or modify synth's corpus or scoring logic
  (`tools/evaluate_scanner.py`, `tools/generate_gold.py`).
- Output MUST target SARIF v2.1.0 specifically — not an earlier or custom variant — for direct
  compatibility with synth's evaluation harness and other SARIF-consuming tools.
- ADRs required by Principle II live under `/decisions/` at the repository root, numbered
  sequentially (`NNNN-title.md`), and are immutable once merged; a changed decision requires a new
  ADR that explicitly supersedes the old one, not an edit to it.
- This constitution deliberately does not fix an initial target language or language set.
  Principle II's per-component ADR process is the designated mechanism for that choice, informed
  by — but not bound to — synth's own Java/Go/Python corpus coverage.

## Development Workflow & Quality Gates

- Each roadmap phase (Phase 0 baseline parity through Phase 4 cross-module, plus stretch Phase 5)
  MUST be independently shippable and evaluated per Principle IV before the next phase begins; no
  phase may start while the prior phase's held-out metrics are outstanding.
- Metrics MUST be tracked per phase, not only at the end: precision/recall/F1 on the held-out set,
  false-positive rate specifically on validated/safe code, and wall-clock/memory scaling as input
  size grows. A regression in scaling behavior is itself a reportable finding, not merely a
  performance nit.
- Every PR touching detection logic, a language frontend, or the shared IR MUST state which
  principle(s) it advances or could put at risk, and MUST link its governing ADR if it introduces
  or changes a component's implementation language.
- Complexity — a new heuristic, a new language, a new dependency — MUST be justified in the PR
  description against a stated principle; unjustified complexity is grounds for review rejection.
- Independent, non-conflicting units of work (e.g., separate language frontends, separate ADR
  research spikes, test-writing running alongside rule-authoring) SHOULD be dispatched to parallel
  AI agents/sessions rather than serialized, whenever the tasks share no mutable state and do not
  depend on each other's output. Work with a genuine sequential dependency (e.g., an ADR's outcome
  gating the component it decides) MUST NOT be parallelized just for throughput.
- All `/speckit-plan` outputs (`plan.md`, `research.md`, `data-model.md`, `contracts/`,
  `quickstart.md`) and other durable planning artifacts SHOULD be committed to the repository
  under the feature's spec directory (`specs/<feature>/`), not left only in ephemeral session or
  chat state, so a plan can be reviewed later or handed to a different AI coding agent without
  regenerating it from scratch.

## Governance

This constitution supersedes all other project practices, templates, and prior informal
agreements for taintscope. Amendments require: (1) a written proposal describing the change and
its rationale, (2) an explicit version bump per the policy below, (3) synchronized updates to any
dependent templates or commands whose wording assumed the prior text, and (4) a recorded entry in
this file's Sync Impact Report. Versioning follows semantic versioning: MAJOR for
backward-incompatible governance or principle removals/redefinitions, MINOR for a new principle or
materially expanded guidance, PATCH for clarifications and non-semantic wording fixes. All PRs and
reviews MUST verify compliance with the six principles above; complexity that is not justified
against a principle MUST be simplified or rejected. Use `/speckit-plan`-generated `plan.md` files
for runtime development guidance beyond what this constitution covers.

**Version**: 1.1.0 | **Ratified**: 2026-09-03 | **Last Amended**: 2026-09-03

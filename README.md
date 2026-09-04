# taintscope

A next-generation static analysis (SAST) scanner, aiming for real cross-module taint-tracking
capability — motivated by a real benchmark run documented in
[bsommers/synth](https://github.com/bsommers/synth).

**Status: pre-spec.** Nothing has been built yet. Start here: [`BETTER_SCANNER.md`](./BETTER_SCANNER.md)
— a design brief covering motivation, goals, proposed architecture, a 5-phase roadmap to
cross-module analysis, and an explicit anti-overfitting evaluation methodology.

## Next steps

This repo is scaffolded with the same Spec Kit tooling `synth` uses
(`.claude/skills/speckit-*`, `.specify/`), ready to turn `BETTER_SCANNER.md` into a real spec:

```text
/speckit-constitution   → establish this project's own governing principles
/speckit-specify        → turn BETTER_SCANNER.md's ideas into a formal spec.md
/speckit-plan            → research.md, data-model.md, contracts/, quickstart.md
/speckit-tasks            → tasks.md
/speckit-implement        → the actual scanner code
```

## Relationship to synth

This repo is a **consumer** of [bsommers/synth](https://github.com/bsommers/synth)'s benchmark
corpus and evaluation harness, not a fork of it. Keeping the tool being benchmarked separate from
the benchmark itself is deliberate — see `BETTER_SCANNER.md` Section 2 for why.

## Backlog and adjacent work

- [`specs/002-capec-attack-annotation`](./specs/002-capec-attack-annotation/spec.md) — a tracked
  but unscheduled feature to annotate findings with their MITRE CAPEC/ATT&CK cross-references.
- [`specs/003-ai-remediation-coordinator`](./specs/003-ai-remediation-coordinator/spec.md) — a
  tracked but unscheduled feature to draft (never auto-apply) reviewable patches for findings,
  scoped to an isolated code-flow sub-graph and re-verified by the deterministic scanner. Distilled
  from an external proposal preserved in that directory's `PROPOSAL.md`.
- [`FUTURE_TOOLS.md`](./FUTURE_TOOLS.md) — ideas that are explicitly **out of scope** for this
  repo (e.g., runtime/behavioral ATT&CK-technique detection), tracked here rather than folded
  into taintscope's own codebase or roadmap.

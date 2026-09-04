# 0001: Phase 1 target source language — Python

**Status**: Accepted
**Date**: 2026-09-03
**Governs**: `specs/001-single-function-taint/` (Phase 1 — single-function taint detection)
**Required by**: Constitution Principle II (Language Selection by Fitness, Not Default)

## Context

BETTER_SCANNER.md §4 states this project is "not multi-language-in-one-pass initially" — Phase 1
must target exactly one source language being scanned. The spec (`spec.md` FR-012) requires
initial coverage of "the full set of taint-flow-shaped vulnerability classes... present in the
synth benchmark corpus," with the exact CWE list enumerated during planning.

This ADR is about which language taintscope *analyzes* in Phase 1 — not the language taintscope is
*implemented in* (see ADR 0002).

## Data gathered

Inspected `bsommers/synth`'s `corpus/TAXONOMY.md` directly (authoritative source for per-language
CWE applicability in that corpus). Findings:

- The corpus covers Java (20 applicable classes), Go (20), and Python (17) — 57 class-instances
  total, matching BETTER_SCANNER.md §2's "57 classes" reference.
- Python omits three classes present for Java/Go, each for a documented language-semantics reason
  unrelated to taint-shape: CWE-476 (NULL Pointer Dereference — "Python's `None`-attribute errors
  aren't a canonical SAST-rule target the way Java NPE / Go nil-deref are"), CWE-190 (Integer
  Overflow — "Python ints are arbitrary-precision; silent fixed-width wraparound doesn't occur"),
  and CWE-362 (Race Condition — "No canonical static-analysis rule for this in mainstream Python
  SAST tools").
- Filtering each language's applicable classes to only the ones that are source-to-sink
  reachability problems (excluding business-logic/absence classes — CWE-862/863/269/276/287/306/
  352 — and the non-dataflow secret-detection class CWE-798, per BETTER_SCANNER.md §1.1's own
  characterization of the absence-type classes) yields:
  - **Python**: 9 taint-shaped classes — CWE-020, 022, 078, 079, 089, 094, 434, 502, 918.
  - **Go**: 11 taint-shaped classes — the Python 9 plus CWE-190 and CWE-476.
  - **Java**: 11 taint-shaped classes — same set as Go.

## Decision

**Python** is the Phase 1 target source language.

## Rationale

- Smallest, most tractable initial rule surface (9 CWEs vs. 11 for Go/Java) without sacrificing
  taint-flow purity — Python's *own* omissions from the corpus are exactly the classes hardest to
  model cleanly as source-to-sink reachability (memory-safety-adjacent and concurrency-adjacent
  issues), so the exclusion isn't an accident of scope-cutting, it's the corpus authors reaching
  the same conclusion independently.
- Reduces frontend-construction risk for the very first phase: Python's grammar has no static
  type system, no generics, and simpler control-flow constructs to model into a CFG than Java or
  Go, lowering the chance that Phase 1 effort is consumed by frontend edge cases rather than the
  taint engine itself.
- Directly reuses `bsommers/synth`'s Python corpus for the SC-001 paired vulnerable/safe validation
  and the Phase-0-equivalent smoke test (see `plan.md` Constitution Check) without any corpus
  modification, per Technology & Tooling Constraints.

## Alternatives considered

- **Go**: rejected for Phase 1 — larger initial CWE surface (11 vs. 9) and a more complex grammar
  (goroutines, defer, interface satisfaction) to build a first CFG/DFG against, with no offsetting
  benefit for a phase explicitly scoped to intraprocedural analysis only.
- **Java**: rejected for Phase 1 — same 11-class surface as Go, plus the added frontend complexity
  of a statically-typed, generics-bearing language; better suited to a later phase once the CPG/
  taint-engine core (Principle I) is proven on a simpler grammar.

## Consequences

- Phase 2+ (cross-file/cross-module, per BETTER_SCANNER.md §5.7) will need its own ADR when a
  second target language is added, since Principle I's shared IR is designed to make that an
  additive frontend, not a rewrite.
- The 9-CWE list (CWE-020, 022, 078, 079, 089, 094, 434, 502, 918) is the authoritative Phase 1
  rule scope; see `specs/001-single-function-taint/research.md` for how each maps to a
  source/propagator/sanitizer/sink shape.

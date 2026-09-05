# 0004: Implementation language for the held-out evaluation harness — Python

**Status**: Accepted
**Date**: 2026-09-05
**Governs**: `specs/006-evaluation-harness/` (the held-out evaluation harness: ingesting a
CVEfixes/DiverseVul/PrimeVul-derived dataset, running flowscope against it, and scoring/reporting
precision, recall, F1, safe-code false-positive rate, and wall-clock/memory scaling).
**Required by**: Constitution Principle II (Language Selection by Fitness, Not Default) — the
harness is a new, standalone component (BETTER_SCANNER.md §6's evaluation tooling, distinct from
the scanner core), so it needs its own language decision rather than inheriting Rust by default.

## Context

The harness is a separate program from flowscope's core engine: it never participates in the
deterministic source-to-sink reachability decision (Principle III scopes that to the engine
itself, unchanged by this feature) and has no runtime-performance requirement of its own — its
cost is dominated by however many times it shells out to the already-built, already-fast
flowscope binary, not by its own execution speed. Its actual job is: parse a dataset distributed as
a SQLite database (CVEfixes) or JSON Lines files (DiverseVul, PrimeVul), materialize before/after
file samples, invoke `flowscope scan` as a subprocess, parse its SARIF output, classify each
sample's outcome, and compute/report statistics.

## Data gathered

| Criterion | Python 3 | Rust |
|---|---|---|
| Memory footprint | Not a differentiator: harness memory is negligible next to the subprocess'd flowscope binary being measured, and CVEfixes/DiverseVul/PrimeVul samples are read one at a time, not loaded wholesale. | Same — not a differentiator for this component. |
| Runtime speed | Not a differentiator: wall-clock is dominated by the flowscope subprocess invocations under measurement, not by the harness's own dataset parsing/statistics loop. | Same — not a differentiator. |
| Long-term maintainability | Strong fit: `sqlite3` (CVEfixes' distribution format), `json`/`csv`, and `statistics` are all standard library — zero new dependencies to ingest every dataset format this feature targets, matching this project's existing "no new dependency where the standard library already covers it" discipline (e.g. Phase 3 added no new crate). Matches the ecosystem synth's own equivalent tool (`tools/evaluate_scanner.py`, already directly referenced in this project's constitution and README) is written in — a maintainer already familiar with that tool transfers directly. | Weaker fit: reading a SQLite file requires a new dependency (`rusqlite` or equivalent) not otherwise needed anywhere in the engine; JSON Lines parsing is fine (`serde_json` already a dependency) but the SQLite path alone adds real new surface area for a component that isn't part of the deterministic core. |
| Domain expressiveness for this problem | Strong fit: dataset ingestion, tabular statistics (precision/recall/F1, percentile scaling comparisons), and CLI scripting are exactly Python's home ground; the whole pipeline is naturally expressed as a short sequence of stdlib calls. | Adequate but more code for the same result: no ergonomic stdlib SQLite/statistics story, so more of the ingestion and scoring logic would be hand-rolled rather than reached for. |

Additional data point: this project's own prior art already treats an evaluation/scoring tool as a
legitimately separate component from the scanner core, written in a different language than the
core engine — `bsommers/synth`'s `tools/evaluate_scanner.py` is Python while flowscope's own
scanner core is Rust (ADR 0002), and the constitution's Technology & Tooling Constraints section
already names that specific script as a design touchstone for "an automated harness."

## Decision

**Python 3** (matching the interpreter version already assumed by `bsommers/synth`'s own tooling,
no new version constraint introduced) for the evaluation harness (`eval/`), calling the already-
built flowscope release binary as a subprocess and parsing its stdout SARIF exactly as any other
external SARIF consumer would — no new coupling to flowscope's internals, no shared code with the
Rust crate.

## Alternatives considered — and rejected

- **Rust, as a second binary in the existing crate (`eval/src/bin/harness.rs`) or a workspace
  member**: rejected because it would require adding a SQLite-reading dependency for a component
  that does not touch Principle III's deterministic core and has no performance requirement of its
  own to justify Rust's usual fitness advantages here (ADR 0002's rationale for the *engine* does
  not transfer to a data-wrangling/reporting tool). Single-toolchain consistency was weighed but
  did not outweigh the maintainability and expressiveness gap for this specific problem shape.
- **Shell scripts (`sh`, matching `.specify/init-options.json`'s `"script": "sh"` convention used
  for Spec Kit's own tooling)**: rejected — computing precision/recall/F1 and structured JSON
  reports in POSIX shell is exactly the kind of task the constitution's Principle II asks a
  component's language choice to fit, and shell fits it poorly next to Python's stdlib.

## Consequences

- This introduces Python as a second implementation language in the repository, alongside Rust.
  This is an explicit, justified exception under Principle II — not a drift back to "default
  language everywhere" the principle's rationale warns against — because the harness is a
  genuinely separate component (evaluation/reporting tooling) with a genuinely different fitness
  profile than the scanner core, the same reasoning that already lets `bsommers/synth`'s own
  tooling be Python while informing (not dictating) flowscope's Rust core.
- `eval/` gets its own lightweight test suite (pytest — the standard convention for a Python
  component, not itself requiring a separate ADR since Principle II's per-component list names
  language choices, not test-framework choices) exercising the ingestion, classification, and
  metrics logic against small synthetic fixtures, independent of any real network access or a real
  CVEfixes/DiverseVul/PrimeVul download.
- The harness communicates with flowscope only through its existing, already-stable external
  contract (CLI invocation, SARIF stdout) — this ADR introduces no new coupling surface that a
  future engine-language change (were one ever justified) would need to account for.

# 0002: Implementation language for the Phase 1 scanner core — Rust

**Status**: Accepted
**Date**: 2026-09-03
**Governs**: `specs/001-single-function-taint/` — the IR/frontend adapter, taint engine, and CLI/
SARIF emitter built for Phase 1.
**Required by**: Constitution Principle II (Language Selection by Fitness, Not Default)

## Context

Principle II requires scoring at least two candidate languages against memory footprint, runtime
speed, long-term maintainability, and the language's ability to precisely express the problem
domain, before implementation begins. This ADR covers the language taintscope itself is
**implemented in** — not the language it analyzes (Python; see ADR 0001).

Phase 1's three components (IR/frontend adapter over the parsed AST, the intraprocedural taint
engine, and the CLI/SARIF emitter) are small enough, and tightly-enough coupled through the shared
IR (Principle I), that splitting them across different implementation languages for this phase
would add cross-language interop cost with no corresponding fitness benefit. They are treated as
one implementation-language decision here; a future phase may split them if a component's fitness
profile diverges enough to justify its own ADR (e.g., a web-facing results dashboard).

## Candidates scored

| Criterion | Rust | Python | Go |
|---|---|---|---|
| Memory footprint | Excellent — no GC, precise control; matters once Principle V's cross-module scale-out arrives | Weakest of the three — interpreter object overhead per AST/CFG node | Good — GC'd but low per-object overhead |
| Runtime speed | Excellent — compiled, no interpreter overhead | Weakest — interpreted | Good — compiled, GC pauses possible |
| Maintainability | Steepest learning curve; borrow-checker friction on graph-shaped data (mitigated by an index-based graph library rather than pointer-heavy structures) | Highest — largest ecosystem, lowest contribution barrier | High — simpler than Rust, mature standard tooling |
| Problem-domain expressiveness | Best — algebraic data types + exhaustive `match` map directly onto closed CPG node/edge kinds and taint-state transitions, with the compiler rejecting an unhandled case | Ad hoc dict/class modeling; no compile-time exhaustiveness check on taint-state transitions | No sum types / exhaustive matching — same missing-case risk as Python, just caught later (at runtime, if at all) |
| Parser tooling fit | `tree-sitter` (chosen parsing library) is implemented in C with `tree-sitter` as a first-party, canonical Rust binding | Solid `tree-sitter` Python bindings; also has a native `ast` module (Python parsing Python) | Solid `tree-sitter` Go bindings |

## Decision

**Rust** for the IR/frontend adapter, taint engine, and CLI/SARIF emitter.

## Rationale

- Constitution Principle III requires the source-to-sink reachability decision to be deterministic
  and reproducible. Rust's algebraic data types and exhaustive `match` make it a compile error to
  leave a CPG node kind or a taint-state transition (source → propagator → sanitizer → sink)
  unhandled — this removes an entire class of "silently wrong" bugs that would otherwise threaten
  determinism, in a way neither Python nor Go's type systems catch at compile time.
- Constitution Principle V requires the analysis to scale toward cross-module, whole-repository
  reach in later phases without a rewrite. Rust's memory/speed profile is the only one of the
  three that doesn't need revisiting once that scale-out begins — choosing it now avoids a
  language migration mid-roadmap.
- The added ramp-up cost is accepted and bounded: Phase 1's scope is deliberately small
  (intraprocedural only, one target language, 9 CWEs — see ADR 0001), and graph-shaped data will
  be represented with an arena/index-based graph library (e.g. `petgraph`) rather than
  pointer-heavy structures, which avoids the worst of Rust's borrow-checker friction for this kind
  of workload.

## Alternatives considered

- **Python**: rejected — best short-term contribution velocity, but its interpreter overhead and
  lack of compile-time exhaustiveness checking directly work against Principle V's scalability
  trajectory and Principle III's determinism guarantee, respectively. Would require a rewrite
  before Phase 4.
- **Go**: rejected — closer to Rust on memory/speed than Python, and simpler to ramp up on than
  Rust, but its lack of algebraic data types / exhaustive `match` reintroduces the same
  missing-case risk as Python for a state-machine-shaped taint engine, just discovered later
  (at runtime, if a test happens to exercise it) rather than at compile time.

## Consequences

- New dependency: a Rust toolchain (stable channel) is required to build and test taintscope.
- `Cargo.toml` pins exact dependency versions; `tree-sitter` + `tree-sitter-python`, `petgraph`,
  `serde`/`serde_json`, and `clap` are the primary crates (see `plan.md` Technical Context).
- Tool releases (the compiled CLI binary, not this constitution) follow semantic versioning per
  the project-wide requirement recorded in `research.md` — a Rust `Cargo.toml` `version` field is
  the natural place to carry that version and expose it via `--version`.

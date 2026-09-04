# 0003: Storage for persisted function summaries — JSON file via existing `serde_json`

**Status**: Accepted
**Date**: 2026-09-04
**Governs**: `specs/004-intrafile-function-summaries/` (Phase 2 — intra-file interprocedural taint
via function summaries), specifically the persisted summary store backing FR-010's incremental
re-analysis requirement and constitution Principle V's "only functions whose source changed... are
re-summarized on a re-run" mandate.
**Required by**: Constitution Principle II (Language Selection by Fitness, Not Default) — Principle
II's own component list names "the summary store" as an example component requiring its own ADR
before implementation begins.

## Context

FR-010 requires that re-analyzing a file with no relevant changes reuse previously computed
function summaries rather than recomputing them. Because flowscope's CLI runs as a fresh process
per invocation (`src/cli/mod.rs` — no daemon, no long-lived state), "reuse" across runs requires
writing summaries to disk between invocations, keyed so an unchanged function (and unchanged
transitive same-file callees) resolves to a cache hit without re-running the taint walk.

This is a new persisted-storage component that didn't exist in Phase 1 (Phase 1's `plan.md`
Technical Context states `Storage: N/A`), so it needs its own fitness-based language/library
choice per Principle II, scored against the same four criteria: memory footprint, runtime speed,
maintainability, and expressiveness for the problem (content-hash-keyed function summary records,
one small file's worth of functions at a time, read-then-write once per scan invocation).

## Candidates scored

| Criterion | JSON file via `serde_json` | Embedded KV store (`redb`) | SQLite (`rusqlite`) |
|---|---|---|---|
| Memory footprint | Minimal — whole cache loaded as a plain `HashMap`, sized to one project's function count, not a database's working-set model | Low, but carries its own page-cache/B-tree machinery sized for workloads far larger than this | Low, but carries a full SQL engine's runtime footprint for a single key→blob lookup pattern |
| Runtime speed | Sufficient — a full read + full rewrite per scan invocation is O(functions in touched files), not a bottleneck next to parsing/taint-walking the same files | Faster for very large, highly concurrent, partial-update workloads — none of which apply here | Comparable; concurrency/ACID guarantees are unused overhead for a single-process CLI |
| Maintainability | Best — zero new dependency; `serde`/`serde_json` are already project dependencies (ADR 0002, research.md #6) for SARIF emission, so this reuses an already-vetted, already-understood crate | New dependency, new on-disk format, new failure modes (corruption/lock recovery) for a benefit this workload doesn't need | New dependency, pulls in a full SQL engine and its own C or bundled-C build (`rusqlite`'s default `bundled` feature) for a single-table key→blob use case |
| Problem-domain fit | Exact fit — the persisted shape is literally "a map from a summary key to a `FunctionSummary` record" (`data-model.md`), which is precisely what a single JSON object models with no impedance mismatch | Over-fit — designed for partial, concurrent, transactional updates; this workload does one read and one write per process lifetime | Over-fit — relational/query capability is unused; every access is a single-key lookup, never a query |

## Decision

**A single JSON file** (`.flowscope/summary-cache.json` by default, relative to the scan's working
directory, following the same override convention as `FLOWSCOPE_RULES_DIR` — see
`contracts/summary-cache-schema.md`), read once at scan start and rewritten once at scan end,
serialized via the project's existing `serde`/`serde_json` dependency. No new crate is added.

## Rationale

- Constitution Principle II requires choosing by fitness, not default — but fitness here points
  directly at the simplest option: the workload (one bulk read, one bulk write, per-process,
  single-writer, no concurrent access, dataset sized to one codebase's function count) has none of
  the traits (concurrent writers, partial/transactional updates, dataset larger than available
  memory, query patterns beyond point lookups) that would justify an embedded database's added
  complexity and dependency surface.
- Reusing `serde_json` (already present for SARIF emission, ADR 0002/research.md #6) means this
  component adds zero new dependencies — directly serving the constitution's Development Workflow
  requirement that "complexity... MUST be justified... against a stated principle; unjustified
  complexity is grounds for review rejection." A new database dependency here would be exactly
  that: complexity with no principle it serves better than the simpler option.
- The cache is explicitly a performance/incrementality optimization, not a correctness-bearing
  store (constitution Principle III's determinism guarantee still holds even with an empty or
  discarded cache — a cache miss just means recomputing, never a wrong answer; see
  `contracts/summary-cache-schema.md`'s soundness note). A corrupt or missing cache file is
  therefore handled by discarding it and recomputing from scratch, not a fatal error — a failure
  mode a hand-rolled JSON file trivially supports and an embedded database would need its own
  corruption-recovery logic for anyway.

## Alternatives considered

- **`redb`** (pure-Rust embedded KV store, no C dependency): rejected — its ACID/concurrent-access
  guarantees solve a problem this single-process, single-writer CLI doesn't have, and it's a new
  dependency for no fitness gain over `serde_json` at this scale.
- **SQLite via `rusqlite`**: rejected — heaviest option (a full SQL engine, typically with a bundled
  C library) for a workload that is a single key→blob map with no query needs; also the only
  candidate that risks reintroducing a non-Rust build dependency, working against ADR 0002's own
  rationale for choosing Rust's toolchain purity.
- **No persisted cache (recompute every run)**: rejected as failing FR-010/constitution Principle
  V outright, not a real alternative — included here only to note it was considered and is the
  behavior a corrupted/missing cache file degrades to, which is why that degradation is safe.

## Consequences

- New dependency: none (`serde`/`serde_json` already present).
- New on-disk artifact: `.flowscope/summary-cache.json` (schema: `contracts/summary-cache-schema.md`).
  Not part of scan output/SARIF — purely an internal performance artifact, safe to delete at any
  time (forces full recomputation, never a wrong answer).
- Cache key stability depends on a *version-stable* content hash, not Rust's `std::hash::Hasher`
  default (`SipHash`, explicitly not guaranteed stable across Rust versions per its own
  documentation) — see `research.md`'s hashing decision for the specific algorithm chosen.

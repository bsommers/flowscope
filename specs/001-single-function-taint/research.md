# Phase 0 Research: Single-Function Taint Detection

**Feature**: `specs/001-single-function-taint/spec.md`
**Date**: 2026-09-03

This document resolves every `NEEDS CLARIFICATION`-shaped unknown left after `/speckit-specify`,
plus the explicit planning-time requirement to adopt semantic versioning for the tool itself.

## 1. Target source language for Phase 1

- **Decision**: Python.
- **Rationale**: see [`decisions/0001-phase1-target-source-language.md`](../../decisions/0001-phase1-target-source-language.md).
  Summary: inspected `bsommers/synth`'s `corpus/TAXONOMY.md` directly; Python's corpus coverage
  (17 of 57 class-instances) already excludes the classes hardest to model as pure taint-flow
  (NULL-deref, integer overflow, race conditions), leaving a clean 9-class taint-shaped surface.
- **Alternatives considered**: Go and Java (11 taint-shaped classes each, more complex grammars) —
  rejected for Phase 1, reserved for later cross-file/cross-module phases.

## 2. FR-012's exact CWE list (Phase 1 rule scope)

- **Decision**: 9 CWE classes, all present in `bsommers/synth`'s Python corpus and all
  source-to-sink shaped:

  | CWE | Slug | Sink shape (Phase 1) |
  |---|---|---|
  | CWE-020 | improper-input-validation | Generic: unvalidated input reaches a sensitive operation |
  | CWE-022 | path-traversal | Untrusted path segment reaches a filesystem read/write call |
  | CWE-078 | os-command-injection | Untrusted string reaches a shell-invoking call |
  | CWE-079 | cross-site-scripting | Untrusted string reaches an unescaped HTML/response-output call |
  | CWE-089 | sql-injection | Untrusted string reaches a query-execution call without parameterization |
  | CWE-094 | code-injection | Untrusted string reaches an `eval`/`exec`-shaped call |
  | CWE-434 | unrestricted-file-upload | Untrusted filename/content reaches a file-write call without type/extension validation |
  | CWE-502 | deserialization-of-untrusted-data | Untrusted bytes reach a deserialization call (e.g., `pickle.loads`) |
  | CWE-918 | ssrf | Untrusted URL/host reaches an outbound HTTP request call |

- **Rationale**: derived by cross-referencing `corpus/TAXONOMY.md`'s per-language applicability
  table against BETTER_SCANNER.md §1.1's own characterization of which classes are absence-based
  (not reachable via taint tracking at all: Missing/Incorrect Authorization, CSRF, Improper
  Privilege Management, Missing/Improper Authentication) and excluding CWE-798 (hardcoded
  credentials), which is a static-secret-detection problem with no untrusted external input, not a
  taint-flow problem.
- **Caveat**: sink/source shapes above are derived from the CWE definitions and corpus slugs, not
  from reading every sample file byte-for-byte. Confirm each shape against the actual
  `corpus/python/cwe-<id>-*/vuln_variant_*.py` / `negative_*.py` files when authoring each
  Detection Rule (`data-model.md`), and adjust if a sample's real shape differs from this table.
- **Alternatives considered**: including CWE-798 (rejected — no data-flow, doesn't fit the
  source/sanitizer/sink model this engine is built around); including the 7 absence-based classes
  (rejected — explicitly called out in BETTER_SCANNER.md §1.1 as classes "a rule-matching engine
  has nothing to pattern-match against for an absence," which applies equally to a taint-flow
  engine).

## 3. Implementation language

- **Decision**: Rust (stable channel).
- **Rationale**: see [`decisions/0002-implementation-language.md`](../../decisions/0002-implementation-language.md).
  Summary: compile-time-exhaustive pattern matching over CPG/taint-state enums directly serves
  Principle III's determinism guarantee; memory/speed profile matches Principle V's scale-out
  trajectory without a future rewrite.
- **Alternatives considered**: Python, Go — both rejected, see ADR 0002.

## 4. Parsing and IR construction

- **Decision**: `tree-sitter` with the `tree-sitter-python` grammar for the concrete syntax tree;
  a hand-built CFG/DFG layer on top, following the Code Property Graph shape described in
  BETTER_SCANNER.md §5.1 (Principle I).
- **Rationale**: `tree-sitter` is error-tolerant (continues past a local syntax error rather than
  aborting the whole parse), which directly supports FR-008's per-file error isolation. It is also
  the parsing library most likely to keep the shared-IR promise (Principle I) intact when a second
  target language is added in a later phase, since the same tree-sitter-based adapter pattern
  works across its many language grammars (including Java and Go, ADR 0001's rejected-for-now
  alternatives).
- **Alternatives considered**: Python's own `ast` module via an embedded interpreter or FFI —
  rejected: reintroduces a Python runtime dependency into a Rust binary for no benefit over a
  native Rust parsing library, and doesn't generalize to Java/Go frontends the way tree-sitter
  does.

## 5. Graph representation

- **Decision**: `petgraph` (arena/index-based graph crate) for the CFG/DFG structure.
- **Rationale**: index-based node/edge references avoid the worst of Rust's borrow-checker
  friction for graph-shaped, frequently-mutated data (ADR 0002's accepted maintainability
  trade-off), and `petgraph` already provides the traversal primitives (DFS/BFS, reachability)
  the taint-propagation walk needs.
- **Alternatives considered**: a hand-rolled adjacency-list graph — rejected as unnecessary
  reinvention for Phase 1's scope.

## 6. SARIF emission

- **Decision**: hand-built SARIF v2.1.0 JSON construction via `serde`/`serde_json`, validated
  against the SARIF v2.1.0 JSON schema in tests, rather than adopting a general-purpose SARIF
  builder crate.
- **Rationale**: no actively-maintained, widely-adopted Rust SARIF-builder crate was identified;
  the SARIF subset this feature needs (`runs[].results[]`, `codeFlows`/`threadFlows`,
  `tool.driver.rules[]`) is small and stable enough to hand-construct and schema-validate in
  tests, per Principle VI.
- **Alternatives considered**: writing SARIF as loosely-typed JSON via `serde_json::json!` macros
  without a typed model — rejected: a typed Rust struct model for the SARIF subset in use gives
  the same compile-time exhaustiveness benefit ADR 0002 cites as the reason for choosing Rust at
  all.

## 7. Tool versioning (semantic versioning requirement)

- **Decision**: the taintscope CLI/binary adopts semantic versioning (MAJOR.MINOR.PATCH),
  independent of the constitution's own versioning (which governs the governance document, not
  the software artifact). The version lives in `Cargo.toml`'s `version` field and is surfaced via
  a `--version` flag (see `contracts/cli-interface.md`).
  - **MAJOR**: a breaking change to the CLI's invocation contract, to the emitted SARIF shape in a
    way existing consumers can't parse, or dropping support for a previously-supported target
    language/CWE without an equivalent replacement.
  - **MINOR**: added detection coverage (a new CWE, a new sanitizer/source/sink pattern) or a new,
    backward-compatible CLI flag.
  - **PATCH**: bug fixes with no change to detection coverage or the CLI/output contract.
- **Rationale**: this session's explicit planning requirement ("require semver semantic
  versioning"). Semver gives downstream consumers (CI pipelines pinning a version, or another
  tool parsing `--version` output) a predictable signal for when a coverage or interface change
  might affect them — directly relevant given FR-004/FR-005's promise of a stable, remap-free
  SARIF/CWE contract (Principle VI): a MAJOR bump is the signal that promise has changed.
- **Alternatives considered**: date-based versioning (e.g., calendar versioning) — rejected: gives
  consumers no signal about whether a given release is safe to adopt without reading a changelog,
  which semver's MAJOR/MINOR/PATCH distinction provides directly.

## 8. Constitution's Phase 0 gate

- **Decision**: Phase 0 ("baseline pattern parity with existing OSS scanners," BETTER_SCANNER.md
  §5.7) is satisfied concurrently by this feature's own build, not as a separately-shipped
  feature. Once the Phase 1 scanner runs against `bsommers/synth`'s Python corpus, its recall on
  the 9 in-scope CWEs is compared against the already-published Semgrep/Bandit/gosec baseline
  figures (3-19% recall, per `SCANNER_COMPARISON.md`) as a CI smoke-test gate (Technology &
  Tooling Constraints: synth as an external, cloned-not-vendored dependency).
- **Rationale**: BETTER_SCANNER.md itself describes Phase 0 as "a sanity floor — not itself the
  goal," with no detection-logic content of its own distinct from Phase 1's. Requiring a separate
  shipped feature for it would produce a phase with nothing to build beyond what Phase 1 already
  builds.
- **Alternatives considered**: spec a standalone Phase 0 feature first — rejected as pure process
  overhead; there is no scanner logic distinct to Phase 0 to specify.

## 9. Performance target

- **Decision**: no fixed numeric performance SLA for Phase 1 (e.g., files/sec or p95 latency).
- **Rationale**: mirrors the spec's own SC-002 reasoning — BETTER_SCANNER.md §8 treats the
  precision/scalability knee as needing empirical measurement, and the constitution's Development
  Workflow & Quality Gates section already requires wall-clock/memory scaling to be tracked per
  phase and treats a regression as a reportable finding in its own right. Inventing a number here
  would be exactly the kind of unjustified assumption Principle IV warns against.
- **Alternatives considered**: adopting a generic industry-standard static-analysis throughput
  figure — rejected as an unsourced assumption with no basis in this project's actual measured
  behavior yet.

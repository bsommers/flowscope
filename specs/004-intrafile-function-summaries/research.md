# Phase 0 Research: Intra-File Interprocedural Taint via Function Summaries

**Feature**: `specs/004-intrafile-function-summaries/spec.md`
**Date**: 2026-09-04

This document resolves every `NEEDS CLARIFICATION`-shaped unknown left after `/speckit-specify` +
`/speckit-clarify`, plus the design decisions needed to reconcile the spec's requirements with
Phase 1's actual shipped behavior (`001-single-function-taint`, `src/engine/propagate.rs`) before
Phase 1 design work begins.

## 1. What Phase 1 already does, and what's genuinely new here

Grounding in `src/engine/propagate.rs`'s own module doc (not assumed): Phase 1 already (a) treats
*every* function's parameters as taint sources when that function is analyzed on its own — not
only "true" entry points — and (b) applies a documented conservative default to any call that
doesn't match a sink/sanitizer rule: assume the call's result is tainted if any argument is
tainted. Together, these two behaviors already cause many same-file helper-indirection patterns
(`bsommers/synth`'s own `vuln_variant_2` fixtures) to produce *a* finding today, without any real
interprocedural analysis — verified empirically per the module doc's own note.

So the marginal value Phase 2 adds is **not** "detect it at all" for the common one-hop case; it is:

1. **Precision** (spec User Story 2): the conservative default is blind — it can't tell a same-file
   helper that fully sanitizes its input from one that doesn't, so it produces false positives
   whenever a caller uses a validated helper's return value. Fixing this requires actually looking
   inside the callee (a real summary), not guessing from the call site alone.
2. **Multi-hop precision** (the `/speckit-clarify` decision): the same false positive compounds
   across chains — a sanitizer two calls deep is invisible to a one-hop conservative default.
   Transitive summary composition (clarification: Option B) is what fixes this, not merely
   detecting more findings.
3. **Explainability** (spec User Story 3): the conservative default's "path" is a single opaque
   call-site step, not the real sequence of locations inside the callee. Real summaries let a
   finding's path descend into the callee's actual sink line.
4. **Incrementality** (constitution Principle V, FR-010): none of Phase 1's per-function analysis
   is cached or reused; a compositional, per-function summary is also what makes re-scanning
   without recomputation possible.

**Decision**: Phase 2 replaces the conservative taint-preserving default *only* for calls that
resolve, by name, to a function defined in the same file. Calls that don't resolve to a same-file
definition (any stdlib/imported/external call, e.g. `os.path.realpath`) keep Phase 1's existing
conservative default entirely unchanged. Phase 1's existing per-function standalone analysis
(every function's own parameters are sources when it's analyzed on its own) is also entirely
unchanged — Phase 2 only *adds* new, more precise, cross-function-attributed findings; it never
suppresses a finding Phase 1 already produces standalone (that would require proving a function is
never reachable with tainted input from *outside* the file too, which same-file analysis can't
soundly do — doing so would violate FR-008 and introduce false negatives).
**Rationale**: this is the only reading that satisfies FR-008 (no regression to Phase 1's existing
single-function behavior) while still delivering FR-003's precision goal; it's also exactly what
the spec's Assumptions section already stated ("no new language or rule class... [only] analysis
composed across the functions already parsed").
**Alternatives considered**: suppressing a callee's standalone finding when every in-file call site
passes only sanitized data — rejected: unsound (the file's callers aren't necessarily the only
callers in the real program) and explicitly forbidden by FR-008.

## 2. Reconciling FR-006/FR-007's "unresolved call" language with FR-008 and the existing default

FR-007's edge case (a call that isn't resolvable to a same-file definition) is written broadly
enough to read as "route every external/stdlib call through the coverage-gap mechanism." Taken
literally, that would fire a coverage-gap finding on nearly every real function (almost all call at
least one stdlib method) and would silently change every existing Phase 1 finding's shape —
directly violating FR-008.

- **Decision**: FR-007's "unresolved call" is scoped to same-file call targets that cannot be
  *structurally* pinned to exactly one same-file function definition — in practice, this phase's IR
  (`src/ir/mod.rs`'s `CallTarget`) cannot yet distinguish a bare-name call to an unassigned local
  variable holding a callable from a bare-name call to an undefined/external name, so true
  "indirect dispatch through a variable or callback" (spec Edge Cases) is not structurally
  detectable in this phase at all — it falls through to the existing conservative default, exactly
  like any other unresolved name, and is documented as a known limitation (same category as Phase
  1's own documented "can't distinguish attacker-controlled param from trusted-caller-constant
  param" limitation), not a coverage gap. A call whose dotted/bare name simply doesn't match any
  same-file function name (the common case: `os.system`, `open`, `str.format`, ...) keeps Phase 1's
  conservative default unchanged, per §1 above.
- **What FR-006's coverage-gap mechanism is actually for in this phase**: a defensive resource
  bound on same-file summary computation itself (§3 below), not target-resolution ambiguity. This
  keeps FR-006 meaningful (constitution Principle V explicitly requires *some* explicit,
  reported give-up mechanism to exist) without contradicting FR-008 or exploding false "gaps" on
  ordinary code.
- **Alternatives considered**: extending the IR now to disambiguate "local variable" vs. "external
  name" call targets so true indirect dispatch could be flagged as a coverage gap — rejected as
  out of scope: no `bsommers/synth` Python fixture exercises this shape (verified against the
  corpus per ADR 0001's own verification discipline), and the IR change needed is unrelated to this
  feature's core value (transitive same-file summary composition); revisit if/when a real fixture
  or held-out sample demonstrates the gap matters (constitution Principle IV).

## 3. Summary computation algorithm: SCC condensation + fixed-point, not naive recursion

- **Decision**: build a same-file call graph (nodes = functions, edges = "caller invokes callee by
  name") using `petgraph` (already a dependency, ADR 0002/research.md #5 §1). Compute strongly
  connected components (`petgraph::algo::tarjan_scc`) and process the condensation in reverse
  topological (bottom-up) order. Within a non-trivial SCC (mutual/direct recursion, FR-005),
  iterate the per-function, per-CWE, per-parameter summary computation to a fixed point: each
  fact (`parameter X reaches a sink under CWE Y` / `parameter X reaches the return value`) is a
  monotonic boolean (`false → true`, never retracted), so an SCC of size *k* is mathematically
  guaranteed to converge in at most *k+1* iterations — a provable bound, not an invented one.
- **Rationale**: this is the direct implementation of constitution Principle V's "compositional...
  summaries... composed at call sites" and satisfies the `/speckit-clarify` decision (transitive
  composition of any depth) and FR-005 (recursion must not loop indefinitely) with a textbook,
  terminating algorithm rather than ad hoc recursion-depth tracking.
- **Consequence for FR-006**: because convergence is provable for any finite same-file call graph,
  there is no *theoretical* case within this phase's scope where summary computation fails to
  complete. FR-006's coverage-gap finding is therefore implemented as a **defensive resource-budget
  safety valve** (e.g., a generous cap on total summary-computation work per file, sized well above
  any real fixture or held-out sample) protecting against pathological/generated input, not a
  routinely-triggered path — and is still explicit and reported per Principle V's requirement,
  never a silent skip, when (not expected to, but structurally possible for) it is hit.
- **Alternatives considered**: naive recursive summary computation with an ad hoc depth counter —
  rejected: depth-counting alone doesn't soundly handle cycles (mutual recursion could still loop
  or require an arbitrary cutoff that under-approximates real chains), where SCC+fixed-point
  handles cycles exactly and depth-independently.

## 4. Per-parameter taint provenance (engine change needed)

- **Decision**: Phase 1's engine tracks taint as `HashMap<String, NodeIndex>` — a variable is
  simply tainted or not, with no record of *which* parameter(s) caused it. Function-summary
  computation needs, per sink hit (or per return statement), which parameter(s) contributed, so a
  single walk of a function's body can populate the *entire* per-parameter summary row at once
  (rather than one walk per parameter). This is implemented by generalizing the taint value from a
  single `NodeIndex` to a small provenance set (the DFG node for path-reconstruction, plus the set
  of contributing parameter names) — an internal engine data-model change, not a new external
  interface.
- **Rationale**: avoids O(parameters) re-walks of every function during summary computation;
  reuses the existing DFG-node-based path machinery (`src/ir/dfg.rs`) unchanged for path
  reconstruction, only enriching what's tracked *alongside* it.
- **Alternatives considered**: one walk per parameter (mark only that parameter tainted, repeat) —
  rejected as unnecessary repeated work; correct but strictly worse than provenance-set tracking
  for no benefit, given the corpus's functions have single-digit parameter counts but summary
  computation runs on every same-file function, every scan.

## 5. Cross-function code-flow path construction (FR-009)

- **Decision**: a function's summary retains, per (CWE, parameter) fact that is `true`, the DFG
  path template from that parameter to the sink (or to the return statement), exactly as Phase 1
  already constructs per-function paths (`Dfg::path_to`, `src/ir/dfg.rs`). When a caller's call
  site is found tainted (via §4's provenance tracking) and the callee's summary says that argument
  position reaches a sink, the finding's `code_flow` is the caller's own path up to and including
  the call-site step, spliced with the callee's stored path template from its corresponding
  parameter onward — each step now also recording which function it belongs to (`CodeFlowStep`
  gains a `function` field; `data-model.md`).
- **Rationale**: directly satisfies FR-009 and spec User Story 3's acceptance scenario (source
  step, the crossing call-site step, sink step, in order, spanning both functions) by reusing
  Phase 1's existing path machinery rather than inventing a second one.
- **Alternatives considered**: re-walking the callee from scratch at every call site instead of
  reusing a stored path template — rejected: defeats the purpose of a *summary* (the whole point is
  computing the callee's shape once and reusing it at N call sites, per constitution Principle V).

## 6. Persisted incremental cache: storage and content-hash key

- **Decision**: see `decisions/0003-function-summary-store.md` for the storage choice (a JSON file
  via the already-present `serde_json`, no new dependency). The cache key for a function is a hash
  of that function's own source span **plus** the already-computed cache keys of every same-file
  function it calls (computed bottom-up during the same SCC/condensation pass as §3, so no extra
  traversal is needed) — this is what makes cache invalidation propagate correctly through callees
  per constitution Principle V's exact wording ("only functions whose source changed, or whose
  callees' summaries changed, are re-summarized").
- **Hash algorithm decision**: use a non-cryptographic but *version-stable* hash (e.g. `FxHash` or
  `XxHash64` via a small, focused crate), not Rust's `std::hash::Hasher` default (`SipHash`),
  because the standard library explicitly documents that its default algorithm is *not* guaranteed
  stable across Rust compiler versions — using it here would silently invalidate the entire cache
  on every toolchain upgrade, undermining FR-010's whole purpose without ever being wrong (a safe
  degradation, but a pointless one worth avoiding with a one-crate, well-justified fix).
- **Rationale**: cryptographic strength isn't needed (the cache is a performance optimization, not
  a security boundary, per ADR 0003) — a fast, stable, non-cryptographic hash is the right
  fitness-based choice (constitution Principle II) for this specific sub-need, distinct from (and
  smaller-scoped than) ADR 0003's storage-format decision.
- **Alternatives considered**: `std::hash::Hasher`/`DefaultHasher` — rejected per its own stability
  disclaimer, above. A cryptographic hash (`sha2`) — rejected as unjustified complexity for a
  non-adversarial cache-key use case; a non-cryptographic stable hash is the fitness-matched choice.

## 7. Coverage-gap finding representation

- **Decision**: represented in SARIF output as a `toolExecutionNotification` (the same channel
  Phase 1 already uses for per-file parse failures, `src/engine/model.rs`'s `ScanError` →
  `contracts/cli-interface.md`), with a distinct, documented `descriptor.id` so tooling can tell a
  coverage gap apart from a parse failure and from a vulnerability `result` — never emitted as a
  `result` itself (a coverage gap is not a finding of a weakness; conflating the two would corrupt
  precision/recall measurement against the evaluation corpus, constitution Principle IV).
  See `contracts/coverage-gap-output.md`.
- **Rationale**: reuses Phase 1's existing SARIF notification channel and schema validity
  (`tests/contract/sarif_schema.rs`) rather than inventing a new SARIF extension; keeps the
  distinction FR-006 requires ("distinguishable... never indistinguishable from 'no vulnerability
  found'") explicit in the output contract, not just in engine-internal state.
- **Alternatives considered**: a custom SARIF `property_bag` flag on a synthetic zero-severity
  `result` — rejected: `results` are specifically vulnerability findings in this tool's existing
  contract and evaluation harness; overloading that channel risks corrupting recall/precision
  scoring against `bsommers/synth`'s gold file, which matches on `results` only.

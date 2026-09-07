# Phase 0 Research: Cross-Service Interprocedural Taint via HTTP/OpenAPI Contracts

Resolves every open technical question implied by `spec.md` and its Technical Context before
Phase 1 design. Each item: Decision, Rationale, Alternatives considered.

**Context on scope**: this feature was split from a combined gRPC+HTTP draft specifically because
HTTP/OpenAPI needs only one narrow, additive IR extension (item 3 below) and zero new
dependencies, while gRPC/`.proto` would have needed a second, larger IR extension (recognizing
methods inside generated `*Servicer` subclasses — classes and methods are entirely unparsed by
flowscope today, verified directly against `src/ir/mod.rs`) plus a new external grammar dependency
(`tree-sitter-proto`). That larger scope is deferred to `specs/009-cross-service-grpc-taint`.

## 1. Service/contract CLI mechanics — reuse Phase 4's multi-root model, add `--contract`

**Decision**: A Service, for this feature, is exactly one Phase 4 Package Root (one top-level path
passed to `flowscope scan`) — no new grouping concept. The CLI gains one new, repeatable flag,
`--contract <path>` (an OpenAPI JSON/YAML file), read alongside the existing `paths` arguments in
the same invocation. Both services' source and the contract linking them must be present in one
invocation — a genuinely separate-invocation/persisted-per-service-summary model is a reasonable
near-term follow-up, not required for this feature's acceptance scenarios.

**Rationale**: reuses Phase 4's already-shipped, already-tested multi-root machinery
(`compute_package_roots`, the Naming Environment's per-root search) instead of inventing a new
grouping concept; keeps the CLI's existing shape (`scan <path>...`) and adds one flag rather than
a new subcommand. Requiring one combined invocation for the MVP is the same incremental-scope
discipline every prior phase applied.

**Alternatives considered**: a `--service <name>=<path>` grouping syntax letting one Service span
multiple Package Roots — rejected for this increment as unnecessary generality. A separate
`flowscope link` step consuming two prior scans' persisted output — rejected as a bigger, separate
undertaking better suited to a later increment once this one is validated.

## 2. OpenAPI parsing — `serde_json`/`serde_yaml`, already-present dependencies

**Decision**: parse an OpenAPI 3.x document (JSON or YAML) by deserializing the `paths` object
into a small, purpose-built Rust struct via `serde` — `{path, method, operationId}` triples only,
ignoring schema/component/security sections entirely. Both `serde_json` and `serde_yaml` are
already dependencies (used for SARIF output and rule-file loading respectively) — no new
dependency at all. A document with no top-level `openapi: "3.x"` key (e.g. a Swagger 2.0 document,
identified by its own `swagger: "2.0"` key) is treated as an unavailable contract (Clarifications:
OpenAPI 3.x only).

**Rationale**: OpenAPI is plain structured JSON/YAML, not a custom grammar — `serde`'s existing,
already-adopted deserialization model is the direct, minimal-footprint fit. This is also why this
feature needs no new external dependency at all, unlike the deferred gRPC increment's
`tree-sitter-proto` requirement.

**Alternatives considered**: a dedicated OpenAPI-spec crate offering full schema validation —
rejected as disproportionate: this feature only ever needs to know "which path and method maps to
which operation," never validates request/response schemas.

## 3. HTTP route handler recognition — a narrow decorator-parsing IR extension

**Decision**: `FunctionIr` gains one new, additive field — `decorators: Vec<DecoratorIr>`
(`{name, first_string_arg}`, e.g. `{name: "app.route", first_string_arg: Some("/users/<id>")}`) —
populated by parsing a function definition's `decorator` nodes (already a native, well-defined
node type in tree-sitter-python's grammar) directly above it. Only a decorator's callee name and
first plain string-literal argument are captured — no keyword-argument parsing (e.g. `methods=`),
no decorator-chaining semantics beyond "this function has these decorators."

**Rationale**: this is the one narrow, purpose-built IR addition this feature actually needs —
verified directly that it doesn't exist today (`FunctionIr` has no `decorators` field through
Phase 4). Python route-registration decorators (Flask's `@app.route`, FastAPI's
`@app.get`/`@app.post`, a typical router's `@router.post`) are a real, common, directly-observable
code shape whose first string argument is conventionally the route path — recognizing exactly this
shape is the minimum surface for FR-001's acceptance scenario, matching Phase 3's own discipline of
scoping `ImportIr` to only the grammar actually observed in real code, not general
decorator/metaprogramming support.

**Alternatives considered**: inferring a route from a framework-specific decorator name allowlist
alone (no path-string extraction), matching purely by function name/heuristics against the OpenAPI
`operationId` — rejected: `operationId` conventions vary too much across real specs to be a
reliable link on their own, while a decorator's own path string is the actual source of truth the
OpenAPI spec itself was generated from (or should match).

## 3a. Correction found during implementation: `Expr::Literal` needed its own text after all

Item 4 below originally assumed "no IR change beyond item 3" for the client side. That assumption
was wrong in one narrow respect, caught while implementing Rule 1's textual URL-to-endpoint match:
`Expr::Literal` (a plain, non-interpolated string) discarded its own text entirely — the parser
only ever needed to know "this is some untainted literal value," never its actual content, through
Phase 4. This feature is the first to need a literal string's real text (to check whether a call's
URL argument textually contains a contract's declared path).

**Decision**: `Expr::Literal` gains one new field, `text: Option<String>` — `Some(...)` only for a
plain string literal (populated from the same `FStringPart::Literal` pieces `parse_string` already
extracts for the f-string case, just concatenated instead of discarded), `None` for every other
literal kind (`true`/`false`/`none`/`integer`/`float`). Verified low-risk before making the change:
every existing consumer of `Expr::Literal` across `engine::propagate`/`engine::summary`/`ir::cfg`
already matches it as `Expr::Literal { .. }` (field-agnostic) or constructs it in test helpers only
— zero call sites needed anything beyond adding the new field.

**Rationale**: the minimal, targeted fix — reusing an existing variant's already-established
"this is a literal, no taint significance" meaning, only recovering the text `engine::services`
specifically needs, rather than inventing a new parallel `Expr` variant that every future `match
Expr` in the codebase would need to additionally account for.

**Alternatives considered**: a new `Expr::StringLiteral` variant, kept separate from `Literal` —
rejected: `Expr::Literal`'s own doc comment already covers "a plain string ... literal with no
sub-expressions," so widening its payload (not its meaning) is the smaller, more consistent change.

## 4. Recognizing an outbound HTTP client call — no new IR, a new engine-side pattern

**Decision**: no IR change beyond item 3. A new engine-side recognizer (in a new
`engine::services` module) matches a call against a small, fixed set of known outbound-HTTP-call
shapes (`requests.get`/`.post`/`.put`/`.delete`, `httpx.get`/`.post`, etc.) — the same
`CallTarget::Dotted`-name-pattern mechanism `rules/python/*.yaml` already uses for sink/sanitizer
recognition, applied here to identify an *outbound call shape* rather than a dangerous operation —
and checks whether its URL/path argument textually contains one of the parsed contract's declared
endpoint paths.

**Rationale**: `CallTarget::Dotted` already flattens `requests.post` to exactly the shape a fixed
name-pattern match needs — no new parsing capability, only a new consumer of it, the same
"no new IR field" precedent Phase 4's `owning_root` and re-export-chain following already
established for engine-side logic built on unchanged IR.

**Alternatives considered**: resolving the destination host/URL to a specific service via DNS or
configuration inspection — rejected outright as runtime/dynamic behavior, out of scope per
constitution Principle III; matching is purely textual (does the call's own path argument, as
written in source, contain the contract's declared path), never inferred from where the request
would actually be routed at runtime.

## 5. Cross-service Naming Environment — same multi-root search, new candidate shape

**Decision**: the (extended, Phase 4) Naming Environment gains one new resolution path, run after
Phase 4's existing package-boundary resolution: given a parsed `HttpContract` and a recognized
Cross-Service Call Site (item 4), search every known Package Root's decorator-tagged `functions`
for a `DecoratorIr.first_string_arg` matching the contract's declared path — collecting matches
across all roots exactly like Phase 4's absolute-import search, resolving `Unresolved` on zero or
more than one match (FR-003's ambiguity rule, unchanged in kind).

**Rationale**: reuses Phase 4's already-proven "search every root, never guess on ambiguity"
algorithm shape rather than inventing a separate one — the contract format differs, but the
resolution discipline (confident-or-unresolved) is identical.

**Alternatives considered**: matching by function/route name alone, without consulting the
contract at all — rejected, this is exactly the "guessing" FR-003 forbids; the contract is what
makes a link *confident* rather than inferred from naming convention alone.

## 6. Per-step service identification in output

**Decision**: extend Phase 4's `CodeFlowStep.package`-label mechanism (`sarif/serialize.rs`,
Phase 4 research.md #6) with the same `roots.len() > 1`-gated pattern: since a Service and a
Package Root are the same thing in this feature's scope (item 1), the existing package label *is*
the service label for this increment — no new field, no new gate.

**Rationale**: item 1's "Service == Package Root" scoping decision makes this free — Phase 4's
existing mechanism already satisfies FR-009's per-step service identification without any new
code.

## 7. No new ADR (constitution Principle II)

**Decision**: no new implementation-language decision point — `serde_json`/`serde_yaml` for
OpenAPI (item 2) are already-present dependencies, and the one new IR extension (item 3) plus the
new engine-side pattern (item 4) all live inside the existing `src/ir/`/`src/engine/` modules,
extending already-decided components. Unlike the deferred gRPC increment, this feature adds **no**
new external dependency at all.

**Rationale**: mirrors Phase 3/4's own identical conclusion — adding grammar coverage or
resolution reach to an existing, already-justified component is not the same as introducing a new
one.

## 8. Evaluation corpus gap (disclosed, mirrors Phase 3/4's own precedent)

**Decision**: `bsommers/synth` has no multi-service or OpenAPI-linked fixtures — SC-001/SC-002
require entirely new, purpose-built samples (an OpenAPI spec and paired vulnerable/safe Python
service pairs), not a reused corpus slice. The held-out evaluation harness
(`006-evaluation-harness`) is not extended by this feature to ingest multi-service samples — a
separate, unscoped follow-up.

**Rationale**: consistent, honest continuation of Phase 3/4's own disclosed gaps rather than
silently assuming coverage that doesn't exist.

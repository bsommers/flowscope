# Feature Specification: Cross-Service Interprocedural Taint via gRPC/`.proto` Contracts

**Feature Branch**: `009-cross-service-grpc-taint`

**Created**: 2026-09-06

**Status**: Backlog — Future Phase (not scheduled; not yet run through `/speckit-clarify` or
`/speckit-plan`)

**Input**: The second of two Phase 5 increments (BETTER_SCANNER.md §5.7). Split off from an
original combined gRPC+HTTP draft (`specs/008-cross-service-http-taint`'s own git history/spec
Input section) specifically to de-risk: HTTP/OpenAPI (008, now shipped/in progress) needed only
one narrow IR extension and zero new dependencies; this increment needs more.

## Why this is deferred, not folded into 008

Verified directly against `src/ir/mod.rs` during 008's own planning: flowscope's shared IR has
never parsed Python classes or methods — only top-level functions, through Phase 4. gRPC servicer
handlers are **always** implemented as methods on a class matching grpcio-tools' own generated
`*Servicer` base-class convention (`class FooServicer(pb2_grpc.FooServicer): def Method(self,
request, context): ...`) — there is no way to implement a gRPC handler in Python without a class.
Closing that gap (a narrow, purpose-built `ServicerMethodIr` — not general class/OOP support,
`specs/008-cross-service-http-taint/research.md`'s sibling decision for `DecoratorIr` is the
model to follow) is real IR-level work comparable in scope to Phase 1's own original grammar
coverage. This increment also needs a new external dependency, `tree-sitter-proto` (verified to
exist and be maintained on crates.io, v0.4.0+, supporting proto2/proto3 grammar), to parse `.proto`
files at all — `.proto` has a real IDL grammar a hand-rolled parser would mishandle, the same
reasoning ADR 0002 already used to choose tree-sitter over regex-based parsing for Python.

The **gRPC client side**, by contrast, needs no new IR — Phase 1's existing `Stmt::Assign` +
`CallTarget::Dotted` shapes already carry what's needed to recognize a `stub = FooStub(channel)`
then `stub.Method(...)` pattern (verified during 008's planning, retained here for when this
increment is picked up).

## Settled scope (carried over from the original combined draft, still applicable)

1. **Same-language first.** Every service is Python (ADR 0001); full polyglot support is separate,
   later future work needing its own Principle II ADR.
2. **Contracts are real, already-existing artifacts** — specifically `.proto` files, never a
   flowscope-invented format.
3. **Client-vs-server role is inferred from generated-code shape** (a client stub invocation vs. a
   `*Servicer` subclass method), never from user-declared role metadata — a single service may act
   as client for some methods and server for others (this increment's own analog of 008's decorator
   recognition).
4. **Dialect scope: proto3 only.** proto2 is out of scope, treated as an unavailable contract per
   the same discipline 008 applies to Swagger 2.0.

## Relationship to `specs/008-cross-service-http-taint`

This increment is designed to reuse 008's shipped mechanism directly, not duplicate it:

- The same `--contract` CLI flag (008's `contracts/cli-interface-addendum.md`) accepts a `.proto`
  file alongside or instead of an OpenAPI file — file *content* determines its kind, not extension.
- The same Cross-Service Call Site / Naming Environment resolution discipline (008's `contracts/
  service-boundary-resolution.md` Rules 1-4) extends with two new candidate shapes (a gRPC stub
  call, a `ServicerMethodIr` handler) rather than a parallel mechanism.
- The same `CodeFlowStep.package`-reuse approach for per-step service identification (008's
  research.md #6) — no new output field needed here either.
- `src/contracts/` (008's new module) is structured so this increment adds `src/contracts/grpc.rs`
  alongside `openapi.rs`, per 008's own Structure Decision.

## Not yet done for this increment

- No `/speckit-clarify` pass run against this scope specifically (008's own two clarifications —
  contract dialect scope, client/server role inference — already answered the equivalent questions
  for gRPC during the original combined draft; both answers are carried over above, but a fresh
  clarify pass should confirm nothing else surfaces once 008 has shipped and this is picked up for
  real planning).
- No `research.md`/`data-model.md`/`contracts/`/`quickstart.md`/`plan.md`/`tasks.md` — those are
  generated when this increment is actually scheduled, informed by whatever 008 turns out to look
  like once implemented (its exact module boundaries, exact CLI flag behavior) rather than
  speculatively duplicated now.

## Prerequisite

`specs/008-cross-service-http-taint` should be implemented and validated first — per the
constitution's own Development Workflow gate ("no phase may start while the prior phase's held-out
metrics are outstanding"), and because this increment is explicitly designed to extend 008's
mechanism rather than build a parallel one.

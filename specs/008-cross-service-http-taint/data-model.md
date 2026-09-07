# Phase 1 Data Model: Cross-Service Interprocedural Taint (HTTP/OpenAPI)

Entities this feature adds or extends. Everything not listed here is unchanged from Phase 4
(`007-cross-module-interprocedural-taint/data-model.md`).

## DecoratorIr (new — `src/ir/mod.rs`, additive to `FunctionIr`)

A decorator directly above a function definition (research.md #3).

| Field | Meaning |
|---|---|
| `name` | The decorator's callee name, flattened the same way `CallTarget::Dotted` already flattens a call (e.g. `app.route`, `router.post`). |
| `first_string_arg` | The decorator's first plain string-literal argument, when present (e.g. `"/users/<id>"`) — `None` if the decorator has no arguments or its first argument isn't a plain string literal. |

`FunctionIr` gains `decorators: Vec<DecoratorIr>`, alongside its existing (unchanged) `name`,
`parameters`, `body`, `start_line` — every Phase 1-4 finding is unaffected, since nothing consumes
this field except this feature's own contract-linking resolution (research.md #5). This is the
**only** new IR field this feature adds — no class/method support is introduced (that is
`specs/009-cross-service-grpc-taint`'s own, larger scope).

## API Contract (new — parsed, not stored on the IR)

An OpenAPI artifact (research.md #2), parsed once per scan invocation from the path(s) given via
`--contract`, independent of and never merged into the per-file IR (mirrors Phase 4's
`owning_root`: computed/consulted, not woven into `SourceFile`).

| Field | Meaning |
|---|---|
| `endpoints` | `Vec<{path: String, method: String, operation_id: Option<String>}>` — from the OpenAPI `paths` object. |

## Cross-Service Call Site (new)

The point in one Service where an HTTP client call matching an `API Contract` endpoint is invoked,
linking the caller's actual arguments to the resolved handler's `FunctionSummary`. The
service-crossing analog of Phase 4's Cross-Package Call Site, resolved through the extended Naming
Environment (research.md #5) using an `API Contract` instead of (or in addition to) Phase 4's
package-based resolution.

## Naming Environment (extended again)

Phase 4's per-scan, multi-root resolution (`005`/`007`'s `NamingEnvironment`) gains one additional
resolution path, consulted for a recognized Cross-Service Call Site specifically: given a parsed
`API Contract`, search every known Package Root's decorator-tagged `functions` for a match,
applying the exact same "zero or more than one match resolves Unresolved" discipline Phase 4's own
multi-root search already established (research.md #5). A call with no available or matching
contract falls through to the pre-existing unresolved-call default, unchanged (FR-007).

## CodeFlowStep (unchanged — service label reuses Phase 4's `package` field)

Per research.md #6, this feature treats one Service as exactly one Package Root, so Phase 4's
existing `CodeFlowStep.package` label already satisfies FR-009's per-step service identification —
no new field.

## Coverage-Gap Finding

Unchanged in kind from Phase 2-4 — its scope now also covers cross-service call chains that
cannot be completed within complexity bounds. An unresolved contract-linked call (no contract, no
match, or ambiguous match) is explicitly **not** a Coverage-Gap Finding — like any other
unresolved call, it falls through to the existing unresolved-call default (FR-007).

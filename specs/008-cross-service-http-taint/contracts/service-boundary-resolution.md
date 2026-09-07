# Contract: Cross-Service Boundary Resolution (HTTP/OpenAPI)

Extends `specs/007-cross-module-interprocedural-taint/contracts/multi-root-resolution-addendum.md`
(read that first). The exact, testable rules FR-001/FR-003/FR-007 are checked against.

## Inputs

- Every Package Root already known to Phase 4's Naming Environment (one per top-level requested
  path — research.md #1: one Service == one Package Root for this increment).
- Every `--contract <path>` file, parsed as an OpenAPI document (research.md #2) into an
  `API Contract`. A contract that fails to parse, or is written in a dialect out of scope
  (Swagger 2.0 — Clarifications), is dropped from this set entirely — never a crash, never a
  partial-parse guess.
- Every `SourceFile`'s decorator-tagged `functions` (`data-model.md`).

## Rule 1 — Recognizing an outbound HTTP Cross-Service Call Site

A call matching a recognized outbound-HTTP-call shape (`requests.get`/`.post`/`.put`/`.delete`,
`httpx.get`/`.post`, etc. — research.md #4, the same `CallTarget::Dotted`-name-pattern mechanism
`rules/python/*.yaml` already uses for sink/sanitizer recognition) whose URL/path argument
textually contains an `API Contract` endpoint's `path` is a candidate Cross-Service Call Site.

## Rule 2 — Recognizing an HTTP route handler

A function whose `decorators` (`data-model.md`) includes an entry whose `first_string_arg` is
present is a candidate route handler for that path.

## Rule 3 — Linking an HTTP call to its handler via an API Contract

A Rule 1 call site matching path `P` is resolved against every `API Contract` in scope whose
`endpoints` contains an entry with that `path`, then against every scanned Package Root's Rule 2
handlers whose `first_string_arg` equals `P`. Resolves only when **exactly one** contract endpoint
matches `P` and **exactly one** scanned handler across every root is decorated with `P` — zero or
more than one of either resolves `Unresolved` (mirrors `multi-root-resolution-addendum.md` Rule 4
exactly, extended to this new candidate shape).

## Rule 4 — Never a coverage gap on its own

A Cross-Service Call Site (Rule 1 shape) that fails to resolve under Rule 3 — no contract
available, the contract doesn't declare that endpoint, or more than one candidate matches — is
handled exactly like Phase 1-4's existing unresolved-call default (FR-007). It is never, on its
own, a Coverage-Gap Finding.

## Determinism (constitution Principle III, unchanged)

Given the same set of input files, the same requested top-level paths, and the same `--contract`
file contents, resolution — Rules 1 through 4 — MUST produce identical results across repeated
runs, with no dependency on contract file evaluation order (mirrors Phase 4's own Determinism
note).

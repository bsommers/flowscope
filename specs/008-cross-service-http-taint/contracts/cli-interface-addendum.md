# Contract Addendum: CLI Interface — `--contract`

Extends `specs/001-single-function-taint/contracts/cli-interface.md` and
`specs/007-cross-module-interprocedural-taint/contracts/cli-interface-addendum.md`. One new flag.

## Invocation

```bash
flowscope scan <path>... --contract <contract-path> [--contract <contract-path> ...]
```

- `<path>...`: unchanged from Phase 1-4 — each top-level path is its own Package Root, and for
  this feature, its own Service (research.md #1).
- `--contract <contract-path>`: repeatable. Each value is an OpenAPI (JSON/YAML) file. File
  content (an `openapi: "3.x"` top-level key), not file extension, determines whether it's
  recognized — a real OpenAPI file renamed with a different extension still parses correctly.

**Example** (the same order/shipping-service shape as the original Phase 5 worked example, this
increment's HTTP form):

```bash
flowscope scan order-service/src shipping-service/src \
  --contract shipping.openapi.yaml
```

## Output

Unaffected in shape from Phase 4's own SARIF output — a cross-service finding's `codeFlows` steps
carry the same `package` label Phase 4 already introduced (research.md #6: Service == Package Root
for this increment), gated the same way (`roots.len() > 1`).

## Unaffected

- A scan with no `--contract` flag behaves identically to Phase 4 — every cross-service call site
  candidate (Rule 1) simply has no contract to resolve against, falling to the unresolved default
  (Rule 4) exactly as if this feature didn't exist for that invocation.
- A single-path invocation (no siblings, with or without `--contract`) remains byte-identical to
  Phase 3's own output — FR-010/SC-006, unchanged from Phase 4's own identical guarantee.

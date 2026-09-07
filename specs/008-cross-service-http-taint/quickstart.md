# Quickstart: Cross-Service Interprocedural Taint via HTTP/OpenAPI Contracts

**Feature**: `specs/008-cross-service-http-taint/spec.md`

A validation guide, not an implementation guide. See `contracts/` for exact resolution rules and
`data-model.md` for entity shapes; see Phase 4's own quickstart for the baseline same-workspace
checks this feature must not regress.

## Prerequisites

A Rust stable toolchain (ADR 0002). No new prerequisite — this feature adds no new dependency
(research.md #7; unlike the deferred gRPC increment, `specs/009-cross-service-grpc-taint`).

## Build

```bash
cargo build --release
```

## Validate: User Story 1 — HTTP cross-service detection via a shared OpenAPI contract (P1)

`tests/fixtures/crossservice/http_basic/`:

```yaml
# shipping.openapi.yaml
openapi: "3.0.0"
paths:
  /labels:
    post:
      operationId: createLabel
```

```python
# order_service/src/entry.py
import requests

def entry(host):
    requests.post("http://shipping/labels", data=host)
```

```python
# shipping_service/src/handler.py
import os
from myapp import app

@app.route("/labels", methods=["POST"])
def create_label(request):
    os.system(f"label-tool --dest {request}")
```

```bash
./target/release/flowscope scan \
  order_service/src shipping_service/src \
  --contract tests/fixtures/crossservice/http_basic/shipping.openapi.yaml
```

**Expected outcome**: a `CWE-078` finding attributed to `entry`, whose `codeFlows` path starts at
`entry`'s parameter `host`, crosses the `requests.post(...)` call, and ends at `create_label`'s
`os.system` call — each step naming its service (Package Root), file, and function (spec
Acceptance Scenario 1; `contracts/service-boundary-resolution.md` Rules 1-3).

## Validate: User Story 1 — chain across three services (Acceptance Scenario 2)

`tests/fixtures/crossservice/chain/`: `order` → `shipping` → `carrier`, two OpenAPI contracts.

```bash
./target/release/flowscope scan \
  order/src shipping/src carrier/src \
  --contract tests/fixtures/crossservice/chain/shipping.openapi.yaml \
  --contract tests/fixtures/crossservice/chain/carrier.openapi.yaml
```

**Expected outcome**: a finding whose path spans all three services, in call order.

## Validate: User Story 2 — cross-service sanitization suppresses the finding (P2)

`tests/fixtures/crossservice/sanitized/`: the handler applies `shlex.quote` before its own
`os.system` call.

```bash
./target/release/flowscope scan \
  order_service/src shipping_service/src \
  --contract tests/fixtures/crossservice/sanitized/shipping.openapi.yaml
```

**Expected outcome**: no `CWE-078` finding at all.

## Validate: User Story 3 — every step names its service (P3)

```bash
./target/release/flowscope scan order_service/src shipping_service/src \
  --contract tests/fixtures/crossservice/http_basic/shipping.openapi.yaml \
  | jq '.runs[0].results[0].codeFlows[0].threadFlows[0].locations[] | .message.text'
```

**Expected outcome**: each step's message names its package/service, file, and function
(`data-model.md`'s reuse of Phase 4's `CodeFlowStep.package`).

## Validate: an unresolved cross-service call is never a coverage gap (FR-007)

```bash
./target/release/flowscope scan order_service/src shipping_service/src
# (no --contract flag at all)
```

**Expected outcome**: no crash, no coverage-gap notification, no fabricated finding — the
`requests.post(...)` call falls straight through to the existing unresolved-call default, exactly
as if this feature didn't exist for this invocation (`contracts/cli-interface-addendum.md`'s
Unaffected section).

## Validate: single-service scan is unaffected (FR-010, SC-006)

```bash
./target/release/flowscope scan tests/fixtures/crossmodule/chain/packages/app/src \
  tests/fixtures/crossmodule/chain/packages/forward/src \
  tests/fixtures/crossmodule/chain/packages/sink/src
```

**Expected outcome**: byte-identical output to Phase 4's own quickstart check for this fixture.

## Validate: Phase 1-4 regression check (FR-008)

Re-run Phase 4's own quickstart (`specs/007-cross-module-interprocedural-taint/quickstart.md`)
unmodified and confirm identical results to those already recorded there.

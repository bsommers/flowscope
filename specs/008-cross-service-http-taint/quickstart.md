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

@app.route("/labels")
def handler(request):
    os.system(f"label-tool --dest {request}")
```

```bash
./target/release/flowscope scan \
  tests/fixtures/crossservice/http_basic/order_service/src \
  tests/fixtures/crossservice/http_basic/shipping_service/src \
  --contract tests/fixtures/crossservice/http_basic/shipping.openapi.yaml
```

**Expected outcome**: a `CWE-078` finding attributed to `entry`, whose `codeFlows` path starts at
`entry`'s parameter `host`, crosses the `requests.post(...)` call, and ends at `handler`'s
`os.system` call — each step naming its service (Package Root), file, and function (spec
Acceptance Scenario 1; `contracts/service-boundary-resolution.md` Rules 1-3).

## Validate: User Story 1 — chain across three services (Acceptance Scenario 2)

`tests/fixtures/crossservice/chain/`: `order` → `shipping` → `carrier`, two OpenAPI contracts.

```bash
./target/release/flowscope scan \
  tests/fixtures/crossservice/chain/order/src \
  tests/fixtures/crossservice/chain/shipping/src \
  tests/fixtures/crossservice/chain/carrier/src \
  --contract tests/fixtures/crossservice/chain/shipping.openapi.yaml \
  --contract tests/fixtures/crossservice/chain/carrier.openapi.yaml
```

**Expected outcome**: a finding whose path spans all three services, in call order.

## Validate: User Story 2 — cross-service sanitization suppresses the finding (P2)

Two fixtures, one per sanitization side (mirroring Phase 2-4's own caller-side/callee-side
sanitizer composition tests):

`tests/fixtures/crossservice/sanitized_by_caller/`: the caller applies `shlex.quote` before the
outbound `requests.post(...)` call.

```bash
./target/release/flowscope scan \
  tests/fixtures/crossservice/sanitized_by_caller/order_service/src \
  tests/fixtures/crossservice/sanitized_by_caller/shipping_service/src \
  --contract tests/fixtures/crossservice/sanitized_by_caller/shipping.openapi.yaml
```

**Expected outcome**: no `CWE-078` finding attributed to `entry` — the outbound-call composition is
suppressed. `handler`'s own file, scanned on its own merits, still independently reports its own
standalone `os.system(request)` finding (unrelated to this feature: any handler with an
unsanitized parameter reaching a sink flags on its own regardless of how — or whether — anything
calls it, same as Phase 1's single-function detection).

`tests/fixtures/crossservice/sanitized_by_handler/`: the handler applies `shlex.quote` before its
own `os.system` call.

```bash
./target/release/flowscope scan \
  tests/fixtures/crossservice/sanitized_by_handler/order_service/src \
  tests/fixtures/crossservice/sanitized_by_handler/shipping_service/src \
  --contract tests/fixtures/crossservice/sanitized_by_handler/shipping.openapi.yaml
```

**Expected outcome**: no `CWE-078` finding at all — the handler's own sink is sanitized, so neither
the cross-service composition nor the handler's own standalone scan reports anything.

## Validate: User Story 3 — every step names its service (P3)

```bash
./target/release/flowscope scan \
  tests/fixtures/crossservice/http_basic/order_service/src \
  tests/fixtures/crossservice/http_basic/shipping_service/src \
  --contract tests/fixtures/crossservice/http_basic/shipping.openapi.yaml \
  | jq '.runs[0].results[0].codeFlows[0].threadFlows[0].locations[] | .message.text'
```

**Expected outcome**: each step's message names its package/service, file, and function
(`data-model.md`'s reuse of Phase 4's `CodeFlowStep.package`).

## Validate: an unresolved cross-service call is never a coverage gap (FR-007)

```bash
./target/release/flowscope scan \
  tests/fixtures/crossservice/http_basic/order_service/src \
  tests/fixtures/crossservice/http_basic/shipping_service/src
# (no --contract flag at all)
```

**Expected outcome**: no crash, no coverage-gap notification, and no finding attributed to
`entry` — the `requests.post(...)` call falls straight through to the existing unresolved-call
default, exactly as if this feature didn't exist for this invocation
(`contracts/cli-interface-addendum.md`'s Unaffected section). `handler`'s own file still
independently reports its own standalone `os.system(request)` finding, same as every other
scenario above — unrelated to contract availability.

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

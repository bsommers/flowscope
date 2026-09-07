# Contract: Cross-Service Boundary Resolution (gRPC/`.proto`)

Extends `specs/008-cross-service-http-taint/contracts/service-boundary-resolution.md`.

---

## Inputs

- Every Package Root already known to Phase 4's Naming Environment (one per top-level requested path).
- Every `--contract <path>` file, parsed as an OpenAPI or `.proto` document into an `ApiContract`.
- Every `SourceFile`'s `functions` (including `is_servicer_method` class methods).

---

## Rule 1 — Recognizing an Outbound gRPC Call Site

A call expression whose target is `CallTarget::Dotted(name)` where `name` ends with a method identifier (e.g. `stub.ProcessOrder` or `client.ProcessOrder`) is a candidate gRPC Cross-Service Call Site.

---

## Rule 2 — Recognizing a gRPC Servicer Handler

A `FunctionIr` whose `is_servicer_method` is `true` is a candidate gRPC servicer handler for its method name.

---

## Rule 3 — Linking a gRPC Call to its Servicer Handler via a `.proto` Contract

A candidate call site invoking method `M`:
1. Is matched against all `grpc_services` in loaded contracts declaring an RPC method with name `M`.
2. Is matched against all scanned `is_servicer_method` handlers named `M`.
3. **Resolves** if and only if:
   - Exactly one contract declares an RPC method named `M`.
   - Exactly one scanned servicer handler across all roots is named `M`.
4. When resolved, the caller's first argument (arg 0) is linked to the handler's `request` parameter (param index 1, after `self`).
5. Zero or $>1$ matching contract RPCs or handlers resolves to `None` (`Unresolved`).

---

## Rule 4 — Never a Coverage Gap on its Own

A candidate gRPC call site that fails to resolve under Rule 3 is treated as an unresolved call — never a crash, never a coverage gap on its own.

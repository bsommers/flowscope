# Implementation Plan: Cross-Service Interprocedural Taint via gRPC/`.proto` Contracts

**Branch**: `009-cross-service-grpc-taint` | **Date**: 2026-09-07 | **Spec**: [spec.md](./spec.md)

---

## Summary

Extends Phase 5's cross-service taint detection mechanism (`specs/008-cross-service-http-taint`) to gRPC service boundaries linked by Protocol Buffer (`.proto`) IDL contracts.

This increment implements:
1. **`.proto` Contract Parser**: Uses `tree-sitter-proto` to parse proto3 IDL service and RPC definitions into `ApiContract`.
2. **Servicer IR Extension (`ServicerMethodIr`)**: Updates `src/ir/parser.rs` to extract class methods from `*Servicer` classes, setting `is_servicer_method: true`.
3. **gRPC Boundary Resolution**: Extends `src/engine/services.rs` to resolve gRPC client stub calls (`stub.Method(...)`) to the appropriate server servicer handler (`def Method(self, request, context):`).
4. **Parameter Mapping & Path Attribution**: Maps client argument 0 to servicer parameter 1 (`request`) and generates multi-service `codeFlows` in SARIF and Markdown reports.

---

## Technical Context

- **Language**: Rust (stable).
- **Target Language**: Python 3.
- **Dependencies**: Add `tree-sitter-proto = "0.6.0"` to `Cargo.toml`.
- **Storage/Cache**: `.flowscope/summary-cache.json` schema extended to serialize `is_servicer_method`.
- **Testing**:
  - Unit tests for `.proto` contract parsing in `src/contracts/grpc.rs`.
  - Unit tests for servicer class/method IR extraction in `src/ir/parser.rs`.
  - Integration tests for gRPC single-hop and multi-hop taint detection.
  - Precision tests for client-side and server-side sanitization.
  - Backward-compatibility regression tests ensuring all Phase 1–5 HTTP and reporting tests pass unmodified.

---

## Architecture & File Structure

```
src/
├── contracts/
│   ├── mod.rs        # Extended ApiContract with grpc_services + content-based parser router
│   ├── openapi.rs    # Existing OpenAPI 3.x parser
│   └── grpc.rs       # NEW: tree-sitter-proto parser for proto3 files
├── engine/
│   └── services.rs   # Extended cross-service resolution for gRPC stub calls
├── ir/
│   ├── mod.rs        # Extended FunctionIr with is_servicer_method: bool
│   └── parser.rs     # Extended class_definition traversal for *Servicer methods
└── cli/
    └── mod.rs        # Contract loading supporting both OpenAPI and .proto
```

---

## Verification & Test Strategy

1. **Unit Tests**:
   - `src/contracts/grpc.rs`: proto3 valid parsing, proto2 rejection, missing syntax rejection, multiple services/methods.
   - `src/ir/parser.rs`: `*Servicer` class method extraction, parameter extraction, non-servicer class ignored.
   - `src/engine/services.rs`: gRPC call site resolution, ambiguity handling, unmatched method handling.

2. **Integration Tests**:
   - `us1_cross_service_grpc_basic`: Client stub $\to$ `.proto` $\to$ server servicer method $\to$ sink.
   - `us1_cross_service_grpc_multi_hop`: Multi-hop chain combining HTTP and gRPC services.
   - `us1_cross_service_grpc_unresolved`: Unmatched gRPC call handled cleanly without coverage gap.
   - `us2_cross_service_grpc_caller_sanitizes`: Client sanitizes before stub call $\to$ 0 findings.
   - `us2_cross_service_grpc_handler_sanitizes`: Server sanitizes request $\to$ 0 findings.
   - `us3_cross_service_grpc_path_attribution`: Steps in SARIF and Markdown report accurately tagged with package names.
   - `grpc_malformed_proto_ignored`: Malformed `.proto` file ignored gracefully.

3. **Regression Tests**:
   - Run entire existing test suite (`cargo test`).
   - Run evaluation harness test suite (`pytest eval/tests`).
   - Run `cargo clippy --all-targets` and `cargo fmt --check`.

# Feature Specification: Cross-Service Interprocedural Taint via gRPC/`.proto` Contracts

**Feature Branch**: `009-cross-service-grpc-taint`

**Created**: 2026-09-06 | **Updated**: 2026-09-07

**Status**: Ready for Implementation

**Input**: The second of two Phase 5 increments (BETTER_SCANNER.md §5.7). Extends Phase 5's cross-service taint tracking across gRPC service boundaries linked by `.proto` IDL contracts, complementing `specs/008-cross-service-http-taint`'s HTTP/OpenAPI support.

## Context & Architecture

Phase 5 Part 1 (`specs/008-cross-service-http-taint`) established the cross-service analysis mechanism: multi-root scanning, `--contract` loading, boundary resolution, and multi-service path attribution in SARIF and Markdown reports.

This increment (`009-cross-service-grpc-taint`) brings gRPC support:
1. **`.proto` Contract Parsing**: IDL service and RPC declarations (`service <Service> { rpc <Method>(<Req>) returns (<Resp>); }`) parsed using `tree-sitter-proto` (proto3 dialect).
2. **Servicer Method IR**: Recognizing Python classes inheriting from `*Servicer` (`class FooServicer(pb2_grpc.FooServiceServicer): def Method(self, request, context): ...`) and extracting servicer methods into IR.
3. **gRPC Client Stub Call Resolution**: Recognizing outbound gRPC client calls (`stub.Method(req)` / `client.Method(req)`), matching them against contract RPC declarations, and resolving to the server's servicer method across scanned roots.

## Scope Decisions

1. **Same-language first**: Scanned services are Python (ADR 0001). Taint flows cross network/process boundaries between Python services.
2. **Real contracts**: Protocol Buffer `.proto` files are the source of truth, never a flowscope-invented format.
3. **Dialect scope**: `proto3` only. Unsupported dialects or syntax errors in `.proto` files are treated as unavailable contracts without crashing (FR-007).
4. **Client/Server role inference**: Server role is inferred from `*Servicer` class definitions and method signatures; client role is inferred from stub method calls.
5. **Parameter mapping**: In `def Method(self, request, context):`, parameter index 1 (`request`) receives the payload argument from the client call.

---

## User Scenarios & Testing

### User Story 1 - Flag taint that crosses a service boundary via gRPC linked by a `.proto` contract (Priority: P1)

A security engineer scans two independently developed Python services — a gateway/client service and a backend RPC service — that share a `.proto` file. The client sends untrusted input via a gRPC stub call `stub.ProcessOrder(user_input)` to the backend servicer `ProcessOrder(self, request, context)` where `request` reaches a command execution sink `os.system(request.cmd)`. The scanner must report a finding spanning both services.

**Acceptance Scenarios**:
1. **Given** two services sharing a `.proto` contract declaring an RPC method, where the client calls it via `stub.Method(tainted_input)` and the server's servicer method uses that argument in a sink, **When** scanned together with `--contract <path.proto>`, **Then** a finding is reported whose path spans from the client source to the server sink.
2. **Given** a chain of services (e.g. HTTP client $\to$ HTTP handler $\to$ gRPC stub $\to$ gRPC servicer $\to$ sink), **When** scanned together with corresponding contracts, **Then** the finding path spans the full transitive multi-protocol chain.
3. **Given** a gRPC call whose arguments are never tainted, **When** scanned, **Then** no finding is reported.
4. **Given** a gRPC stub call where no matching contract or handler exists, **When** scanned, **Then** it is treated as unresolved (never fabricated, never a crash, never a coverage gap on its own).

---

### User Story 2 - Don't flag flows sanitized on either side of the gRPC boundary (Priority: P2)

A developer sanitizes untrusted input before invoking `stub.Method(sanitized_input)` on the client, or the server servicer method sanitizes `request` before passing it to a sink. The scanner must recognize that the taint was neutralized and report no finding.

**Acceptance Scenarios**:
1. **Given** a caller that sanitizes untrusted data before passing it to a gRPC stub call, **When** scanned, **Then** no finding is reported.
2. **Given** a server servicer handler that sanitizes `request` before using it in a sink, **When** scanned, **Then** no finding is reported.
3. **Given** a partial sanitizer on a multi-parameter servicer method, **When** only one parameter is sanitized, **Then** taint flowing through the unsanitized parameter is still reported.

---

### User Story 3 - Transparent path attribution and backward compatibility (Priority: P3)

The finding's SARIF `codeFlows` and Markdown flow diagrams clearly identify which steps occur in which service package (using `CodeFlowStep.package`). Single-service scans, HTTP-only cross-service scans, and existing single-file/cross-file findings remain 100% unaffected.

**Acceptance Scenarios**:
1. **Given** a cross-service gRPC finding, **When** SARIF output or Markdown report is generated, **Then** every step in the `codeFlow` includes the appropriate `package` attribute identifying the service.
2. **Given** existing Phase 1–4 tests and Phase 5 HTTP tests, **When** run, **Then** all pass with byte-identical SARIF structure and zero regressions.

---

## Functional Requirements

- **FR-001**: Support `.proto` (proto3 syntax) contract files supplied via `--contract <path>`.
- **FR-002**: Extract service names and RPC methods (`name`, `input_type`, `output_type`) from valid proto3 files.
- **FR-003**: In `src/ir/parser.rs`, parse `class_definition` nodes matching `*Servicer` naming and extract contained method `function_definition`s into `FunctionIr`.
- **FR-004**: In `src/engine/services.rs`, recognize gRPC client stub calls `stub.<Method>(...)` as candidate cross-service call sites.
- **FR-005**: Resolve gRPC stub calls to target servicer methods using loaded `.proto` contracts when exactly one matching RPC and exactly one matching servicer method exist across scanned roots.
- **FR-006**: Support cross-service multi-hop chains combining both HTTP (OpenAPI) and gRPC (`.proto`) boundaries.
- **FR-007**: An unresolvable gRPC call, malformed `.proto` file, or unsupported proto2 dialect MUST NOT crash the scanner and MUST NOT produce a coverage gap on its own.
- **FR-008**: Respect sanitizers applied either before the stub call or inside the servicer method.
- **FR-009**: Output finding steps with distinct `package` / service labeling in SARIF `codeFlows` and Markdown/ASCII diagrams.
- **FR-010**: Maintain determinism (Constitution Principle III) and zero regressions for existing scans.

---

## Success Criteria

- **SC-001**: Full cross-service taint detection across gRPC boundaries verified by automated integration tests for single-hop and multi-hop scenarios.
- **SC-002**: Precision verified: 0 false positives when sanitization occurs on client or server.
- **SC-003**: Robustness: non-proto3 or invalid contract files gracefully ignored without crashes.
- **SC-004**: Compatibility: All existing test suites (unit, integration, SARIF schema, eval harness) pass with zero regressions.
- **SC-005**: Code quality: Clean `cargo fmt` and `cargo clippy --all-targets` pass.

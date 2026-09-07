# Feature Specification: Cross-Service Interprocedural Taint via HTTP/OpenAPI Contracts

**Feature Branch**: `008-cross-service-http-taint`

**Created**: 2026-09-06

**Status**: Draft

**Input**: User description: "Phase 5 (stretch), split to de-risk" — the first of two increments
delivering Phase 5 of the flowscope roadmap (BETTER_SCANNER.md §5.7): cross-service
interprocedural taint detection via explicit API-boundary contracts, the "polyglot microservice"
scenario synth's own originating design note called out and deferred.

This feature was originally drafted covering both gRPC/`.proto` (primary) and HTTP/OpenAPI
(secondary) as one increment. During planning, a real, verified finding changed that ordering:
gRPC servicer handlers are always Python **class methods** (grpcio-tools' own codegen convention),
but flowscope's shared IR has never parsed classes or methods at all — only top-level functions,
through Phase 4. Closing that gap is real, IR-level work comparable in scope to Phase 1's original
grammar coverage, plus a new external grammar dependency (`tree-sitter-proto`) to parse `.proto`
files at all. HTTP/OpenAPI needs neither: a typical Python route handler (Flask `@app.route`,
FastAPI `@app.get`) is an ordinary decorated top-level function, and OpenAPI's JSON/YAML shape is
directly deserializable with dependencies (`serde_json`/`serde_yaml`) flowscope already has. This
feature is deliberately re-scoped to ship the smaller, lower-risk HTTP/OpenAPI capability first and
validate the whole cross-service mechanism (contract parsing, boundary resolution, sanitizer
composition, path attribution) before taking on the class/method IR work. The deferred gRPC/`.proto`
increment is tracked separately as `specs/009-cross-service-grpc-taint` (Backlog — Future Phase,
not yet planned).

Two scope decisions remain settled here, unchanged from the original draft:

1. **Same-language first.** Every service in scope for this feature is Python (flowscope's only
   supported source language, ADR 0001) — the taint flow crosses a process/network boundary, not
   a language boundary. Full polyglot support (a service written in Go, Java, etc.) requires a new
   language frontend — separate future work needing its own constitution Principle II ADR, out of
   scope here, not ambiguously deferred.
2. **Contracts are real, already-existing artifacts, never a flowscope-invented format** — an
   OpenAPI spec the two services already share or independently reference. This matches this
   project's consistent precedent (Phase 3/4 resolve real Python import/package semantics, never
   an invented linkage file): flowscope parses an artifact that already exists for an unrelated
   reason; it never requires a new flowscope-specific declaration file.

## Clarifications

### Session 2026-09-06

- Q: Which specific version of OpenAPI should this feature parse? → A: OpenAPI 3.x only — the
  dominant modern standard in current real-world use. Swagger 2.0 is explicitly out of scope for
  this feature (a contract in Swagger 2.0 format is treated as an unparseable/unavailable
  contract per the existing malformed-contract edge case, not a partial-support attempt).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Flag taint that crosses a service boundary via an HTTP call linked by a shared OpenAPI contract (Priority: P1)

A security engineer scans two independently-developed Python services — for example, an
order-processing service and a shipping service, connected by an HTTP call to an endpoint one of
them already documents in an OpenAPI spec the other references — and wants a finding when
untrusted data reaches a dangerous operation even when the source and the sink are in different
services, connected by an ordinary HTTP client call to another service's REST endpoint.

**Why this priority**: this is the entire reason Phase 5 exists — BETTER_SCANNER.md names it "the
stated ultimate goal" continuation once same-repository composition (Phases 2-4) is exhausted.
Every same-workspace flow Phase 4 already catches has a cross-service sibling this phase exists to
close, for the common case of two services that were never going to be scanned together as one
workspace in the first place. This increment's own priority (over the deferred gRPC increment) is
that it validates the entire cross-service mechanism — contract parsing, boundary resolution,
sanitizer composition, path attribution — using only IR capability this feature can add narrowly
and safely (decorator recognition), rather than the larger class/method IR work gRPC needs.

**Independent Test**: Scan two independently-developed services that share an OpenAPI contract
declaring an endpoint, where one service calls it via an outbound HTTP client call with untrusted
data and the other's decorated route handler performs a dangerous operation on that argument, and
confirm a finding is reported identifying the true source-to-sink flow spanning both services.

**Acceptance Scenarios**:

1. **Given** two services sharing an OpenAPI contract declaring an endpoint, where one calls it via
   an outbound HTTP client call with untrusted data and the other's decorated route handler
   performs a dangerous operation on that argument, **When** both services are scanned together
   with the shared OpenAPI contract, **Then** a finding is reported whose path spans both services,
   from the original untrusted parameter to the dangerous operation.
2. **Given** a chain of three or more services connected by shared OpenAPI contracts, **When**
   untrusted data flows through the whole chain to a dangerous operation in the last service,
   **Then** the scanner reports a finding whose path spans all of them — the same any-depth
   transitive composition Phase 2-4 already guarantee, now extended across service boundaries.
3. **Given** an HTTP call whose target endpoint is never actually reached by untrusted data,
   **When** the scanner analyzes the linked services, **Then** it reports no finding for that call.
4. **Given** an HTTP call that cannot be linked to a specific handler — no contract was supplied,
   the contract doesn't define that endpoint, or the contract or the scanned services are
   ambiguous about which handler it reaches — **When** the scanner analyzes the services, **Then**
   it treats the call exactly like Phase 1-4's existing unresolved-call default: never guessed,
   never fabricated, never silently dropped.

---

### User Story 2 - Don't flag flows a same-boundary sanitizer already neutralizes (Priority: P2)

A security engineer wants the scanner to recognize when data is fully sanitized on either side of
a service boundary — by the caller before an outbound call, or by the callee's handler before its
own dangerous operation — so that code relying only on that sanitized result is not flagged, the
same false-positive discipline Phase 2-4 already apply across a file, package, or workspace
boundary, now extended across a service boundary.

**Why this priority**: direct cross-service analog of Phase 2-4's own precision stories and the
project's founding false-positive motivation (BETTER_SCANNER.md §1.2). Ranked below User Story 1
for the same reason every prior phase's precision story was ranked below its detection story: a
scanner with no cross-service detection at all has nothing yet to be over-precise about.

**Independent Test**: Scan two services where the caller sanitizes untrusted data before an
outbound contract-linked call, or the callee's handler sanitizes it before its own dangerous
operation, and confirm no finding is reported.

**Acceptance Scenarios**:

1. **Given** a caller that fully sanitizes untrusted data before passing it into an outbound
   contract-linked call, **When** the scanner analyzes the linked services, **Then** it reports no
   finding for that call.
2. **Given** a callee's handler that fully sanitizes the data it receives via a contract-linked
   call before using it in what would otherwise be a dangerous operation, **When** the scanner
   analyzes the linked services, **Then** it reports no finding.
3. **Given** a callee's handler that sanitizes one of two parameters received via the call but not
   the other, and the caller passes untrusted data into the unsanitized parameter, **When** the
   scanner analyzes the linked services, **Then** it reports a finding.

---

### User Story 3 - See the full path across service boundaries (Priority: P3)

A security engineer investigating a cross-service finding wants to see every step data took, in
true order, including which service, package, file, and function each step occurred in, so they
can judge whether it's real without manually opening every service's repository and tracing the
contract by hand.

**Why this priority**: continues Phase 4's own path-attribution explainability goal, but only has
something new to show once User Story 1 produces cross-service findings at all.

**Independent Test**: Take a finding produced by User Story 1's first acceptance scenario and
confirm the report's path includes, for every step, its service, package, file, and function, in
true execution order.

**Acceptance Scenarios**:

1. **Given** a finding whose source and sink are in different services, **When** the finding's
   path is inspected, **Then** every step identifies its service, package, file, and function, in
   order, with no step omitted.
2. **Given** a finding entirely within one service (whether single-function, same-file,
   same-package, or same-workspace cross-package per Phase 1-4), **When** the finding's path is
   inspected, **Then** it is unaffected by this feature and matches Phase 4's existing behavior.

---

### Edge Cases

- What happens when a contract references an endpoint that doesn't exist in either scanned
  service's own code? The call is treated as unresolved — the contract names something the
  scanner can't find, so it falls through to Phase 1-4's existing unresolved-call default, never
  fabricated.
- What happens when a contract or the scanned services are ambiguous about which handler a call
  reaches (e.g., two scanned services both implement a route decorated with the same path)?
  Treated as unresolved, never guessed — the same discipline Phase 3/4's own ambiguous-import edge
  case already applies.
- What happens when one service is scanned without the contract its cross-service calls depend
  on, or without its service partner included at all? The call cannot be linked and is treated
  exactly like an unresolved call — the scanner's behavior for that service alone is otherwise
  unaffected.
- What happens when a chain of contract-linked calls cycles between services (Service A calls
  Service B, which calls back into Service A)? The scanner must not loop indefinitely or crash,
  mirroring Phase 3/4's own same-scan and cross-package import-cycle handling.
- What happens when a supplied contract file itself is malformed, unparseable, or written in a
  dialect this feature doesn't parse (Swagger 2.0 — out of scope per Clarifications)? Treated as
  no contract being available for the calls it would have described — the scanner does not crash,
  and affected calls fall through to the unresolved-call default.
- What happens when a service is scanned entirely on its own, with no contract and no sibling
  service? The scanner behaves identically to Phase 4's existing single-workspace scan of that
  service (FR-010).

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: System MUST detect a taint flow in which untrusted data is passed into an outbound
  HTTP client call in one independently scanned service, and reaches a dangerous operation inside
  that endpoint's route-handler implementation in another independently scanned service, linked
  via a shared OpenAPI contract.
- **FR-002**: System MUST recognize when data is fully sanitized on either side of a service
  boundary — by the caller before the outbound call, or by the callee's handler before its own
  dangerous operation — so that code relying only on the sanitized result is not flagged.
- **FR-003**: System MUST resolve a contract-linked call to the specific handler it names, and
  MUST NOT guess a resolution when the contract or the scanned services are ambiguous about which
  handler a call reaches.
- **FR-004**: System MUST evaluate each cross-service call site independently, using that call
  site's actual arguments, consistent with Phase 2-4's existing per-call-site independence.
- **FR-005**: System MUST handle services whose contract-linked calls cycle between them, directly
  or transitively, without failing to terminate or crashing the scan.
- **FR-006**: When the scanner cannot complete cross-service analysis for a function or call chain
  within its complexity bounds, it MUST report an explicit, distinguishable coverage-gap finding,
  consistent with and extending Phase 2-4's existing coverage-gap mechanism to the cross-service
  scope.
- **FR-007**: An HTTP call that cannot be linked to a specific handler — no contract was supplied,
  the contract doesn't define that endpoint, or resolution is ambiguous (FR-003) — MUST be handled
  exactly as Phase 1-4 already handle any other unresolved/unrecognized call today, unchanged by
  this feature — never a coverage gap on its own.
- **FR-008**: Findings produced entirely within a single service (whether single-function,
  same-file, same-package, or same-workspace cross-package per Phase 1-4) MUST continue to match
  Phase 4's existing behavior unchanged by this feature.
- **FR-009**: Every finding whose source and sink are in different services MUST report an
  ordered, complete path spanning every service, package, file, and function in the chain,
  identifying which service each step belongs to in addition to Phase 4's existing per-step
  package, file, and function identification.
- **FR-010**: Scanning a single service alone, without a contract or any sibling service included
  in the same analysis, MUST produce output identical to Phase 4's existing behavior for that same
  service scanned as an ordinary workspace — this feature must not change output for any scan that
  doesn't actually span multiple services.
- **FR-011**: Re-analyzing a set of services in which no involved service's source or contract
  changed, and none of whose contract-linked functions' summaries changed, MUST reuse previously
  computed results rather than recomputing them from scratch, consistent with and extending
  Phase 2-4's existing incremental re-analysis across the service boundary.

### Key Entities

- **Service**: One independently developed and independently scanned Python codebase (itself
  potentially a Phase 4 multi-package workspace) that this feature treats as a unit connected to
  other services via API Contracts — extending Phase 4's "workspace" scope from "packages the user
  scans together in one invocation" to "services that were never going to be scanned together at
  all."
- **API Contract**: A real, already-existing external artifact — an OpenAPI spec — that two or
  more Services already share or independently reference, parsed to link a call site in one
  Service to a handler in another. Never a flowscope-invented format, and never itself a subject
  of vulnerability detection (it describes an API shape, not source code being scanned).
- **Cross-Service Call Site**: The point in one Service where an HTTP client call matching an
  OpenAPI-described endpoint is invoked — the service-crossing analog of Phase 4's Cross-Package
  Call Site, resolved through the API Contract instead of the Naming Environment.
- **Coverage-Gap Finding**: Unchanged in kind from Phase 2-4 — its scope now also covers
  cross-service call chains that cannot be completed within complexity bounds, not only same-file,
  same-package, or same-workspace ones.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: On an evaluation corpus of paired vulnerable/safe multi-service samples connected via
  OpenAPI contracts, the scanner reports a finding for every vulnerable sample where the source
  and sink are split across a service boundary.
- **SC-002**: On that same corpus, the scanner reports zero findings for safe samples where a
  cross-service sanitizer fully neutralizes the data before it would otherwise reach a dangerous
  operation.
- **SC-003**: A security engineer reviewing a cross-service finding can identify the complete
  source-to-sink path — including which service, package, file, and function each step belongs
  to — by reading the report alone, without opening every service's repository to manually trace
  the contract.
- **SC-004**: Re-scanning a set of services with no source or contract changes since the prior run
  does not require redoing the analysis work already completed on that run.
- **SC-005**: When any function's cross-service analysis cannot be completed within the scanner's
  complexity bounds, the engineer sees an explicit indication of which function was affected,
  distinguishable from both a vulnerability finding and a clean result.
- **SC-006**: Scanning a single service on its own, without a contract or any sibling service,
  produces output identical to what Phase 4 already produces for that same service scanned alone.

## Assumptions

- "Service" means one independently developed, independently scanned codebase; the exact
  mechanics of how a user tells flowscope which services and which contract connects them are an
  implementation decision for planning, not fixed by this spec — mirroring Phase 3/4's own
  precedent of leaving exact resolution mechanics to planning.
- Full polyglot support (a service written in a language other than Python) is explicitly out of
  scope for this feature — a deliberate, settled boundary, not an oversight. Building a new
  language frontend is separate future work requiring its own Principle II ADR.
- gRPC/`.proto` support is explicitly deferred to a separate, later increment
  (`specs/009-cross-service-grpc-taint`, Backlog — Future Phase) — not part of this feature's
  deliverable. This feature's own detection/resolution/explainability mechanism is designed so
  that increment can extend it without rework, but building that extension is not this feature's
  job.
- Parsing OpenAPI artifacts is new capability this feature adds — unlike Phase 1-4, which parse
  only Python source — but the artifact is not itself scanned for vulnerabilities; it is metadata
  consumed purely to link a call site to a handler, never a subject of detection rules in its own
  right. Scope is OpenAPI 3.x only (Clarifications); Swagger 2.0 is out of scope, treated as an
  unavailable contract rather than a partial-support attempt.
- A route handler is recognized by a decorator directly above a function definition (e.g. Flask's
  `@app.route`, FastAPI's `@app.get`/`@app.post`) whose first plain string argument matches the
  OpenAPI contract's declared path — the real, observable code shape these frameworks already use,
  not a new flowscope-specific convention.
- An unresolved HTTP call (FR-007) falls through to Phase 1-4's existing generic unresolved-call
  handling — the same conservative default already used for any unrecognized call — rather than
  becoming a new kind of coverage gap. This preserves Phase 3/4's own precedent that "no link
  available for a foreign call" is exactly as unremarkable as "no scanned file for an import."
- This feature performs no runtime or dynamic analysis of actual service traffic — an API Contract
  is a static artifact describing an API's shape, consulted the same way flowscope already
  consults source code, consistent with constitution Principle III.
- The `bsommers/synth` corpus has no multi-service fixtures — consistent with Phase 3/4's own
  disclosed corpus gaps for multi-file and multi-package samples — so SC-001/SC-002's evaluation
  corpus requires new, purpose-built multi-service samples.
- This feature does not extend the held-out evaluation harness (`006-evaluation-harness`) to
  multi-service samples; that remains a separate, unscoped follow-up, not part of this feature's
  deliverable.
- This feature targets the same CWE rule classes Phase 1-4 already established; no new rule class
  is added — only the reach of existing composition across a new kind of boundary.

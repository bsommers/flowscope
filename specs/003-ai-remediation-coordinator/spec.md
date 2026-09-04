# Feature Specification: AI-Assisted Remediation Coordinator

**Feature Branch**: `003-ai-remediation-coordinator`

**Created**: 2026-09-03

**Status**: Backlog — Future Version (not scheduled; not yet run through `/speckit-plan`)

**Input**: A user-provided external design proposal, "GA-SAST: Graph-Augmented Static Application
Security Testing System," preserved verbatim in [`PROPOSAL.md`](./PROPOSAL.md). Its Module A
(Graph Extraction Engine) and Module B (Vulnerability Rules Engine) substantially restate
taintscope's own already-decided architecture under different names; Module C (an "AI Remediation
Coordinator" that isolates a vulnerability's sub-graph, drafts a patch via an LLM, and re-verifies
it) is the genuinely new capability, and is what this feature specifies.

## Relationship to the original proposal — read before implementing

- **Do not re-architect taintscope's graph/IR layer to match Module A/B verbatim.** The proposal
  describes a generic external "Graph Database" and a naive per-source-per-sink shortest-path
  search; taintscope already has a decided architecture for this: constitution Principle I's
  per-file semantic IR, ADR 0001/0002's language choices, and BETTER_SCANNER.md §5.3's
  compositional, function-summary-based approach — chosen specifically because it scales in ways a
  pairwise shortest-path search over a monolithic graph does not (BETTER_SCANNER.md §5.3's
  precision/scalability discussion). This feature builds Module C **on top of** taintscope's
  existing/evolving engine and IR, not as a parallel or replacement system.
- Any language/library/orchestration choice for this feature still goes through constitution
  Principle II's ADR process when it's picked up. The original proposal's own closing question
  ("what language and library framework do you propose?") is exactly the question an ADR answers
  — it is deliberately left open here, not decided in this spec.
- This is the concrete instantiation of BETTER_SCANNER.md §7's already-stated, previously abstract
  "hybrid LLM role" — "triaging and explaining findings," and "suggesting candidate... patterns for
  human review... never auto-applied." Module C is that role, made concrete for remediation
  specifically.

## Why this is its own feature, not part of 001 or 002

Like `002-capec-attack-annotation`, this is a downstream consumer of findings — it depends on a
working detection engine and IR (Phase 1+ of BETTER_SCANNER.md's roadmap) but adds no detection
logic of its own, and is orthogonal to the roadmap's analysis-depth axis (single-function →
cross-module). It additionally depends on `001`'s User Story 3 output specifically (see
Assumptions) in a way `002` does not.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Get a draft fix, not just a finding (Priority: P1)

A security engineer, or the developer who owns the flagged code, wants a concrete, reviewable
draft patch for a finding — scoped tightly to the actual vulnerable path — so they can evaluate a
fix in context without re-reading the whole file or repository.

**Why this priority**: turns a finding into actionable remediation work; the natural next step
after detection (Phase 1+) and exploitation-context annotation (`002`).

**Independent Test**: Given a finding with its full code-flow path (Phase 1 FR-006), request a
remediation suggestion and confirm the response is a patch touching only the finding's
source-to-sink path file(s) plus their immediate calling/imported context — never the whole
repository.

**Acceptance Scenarios**:

1. **Given** a finding, **When** remediation is requested, **Then** the system returns a patch
   proposal scoped to the finding's code-flow path plus immediate parent/sibling context
   (functions, imports) — never the full repository.
2. **Given** a returned patch, **When** it is applied to a scratch copy of the code and the
   scanner is re-run, **Then** the system reports whether the original finding still reproduces
   (verification), without ever claiming the patch is safe to merge.

---

### User Story 2 - Never auto-merge an LLM-authored change (Priority: P1)

A security engineer wants every AI-drafted patch to require explicit human review before it
touches real code, matching how the project already treats every other LLM suggestion.

**Why this priority**: non-negotiable per constitution Principle III — an auto-merged,
LLM-authored code change is exactly the "auto-applied" outcome the constitution already forbids
for any LLM-suggested pattern.

**Independent Test**: Confirm the coordinator's output is always a proposed diff/patch object,
never a direct commit or file write to the repository under analysis.

**Acceptance Scenarios**:

1. **Given** a generated patch, **When** the coordinator completes, **Then** no file in the
   scanned repository has been modified — the patch exists only as output for a human to review
   and apply.

---

### Edge Cases

- What happens when the LLM-drafted patch doesn't actually resolve the finding on
  re-verification? The system MUST report this plainly (e.g., "patch did not resolve finding X")
  rather than presenting an unverified patch as a fix.
- What happens when a real fix would require a change outside the isolated sub-graph's context
  (e.g., a schema change several layers away)? The system MUST say so rather than emit a partial
  or misleading patch.
- What happens for a finding with no clear localized fix (e.g., an architectural issue)? The
  system MUST be able to decline to propose a patch rather than fabricate one.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: System MUST isolate, for a given finding, only the nodes/edges on its code-flow
  path plus immediate parent/sibling context — never the entire graph or repository — as the
  LLM's input context.
- **FR-002**: System MUST label every LLM-drafted change as a proposal requiring human review; it
  MUST NOT write directly to the scanned repository.
- **FR-003**: System MUST re-run the deterministic scanner against a proposed patch to check
  whether the original finding still reproduces, and report that result alongside the patch.
- **FR-004**: System MUST be able to decline to produce a patch, rather than fabricate one, when a
  finding has no localized fix within the isolated context.
- **FR-005**: The LLM's role in this feature MUST remain confined to drafting the patch text
  itself — the reachability/verification decision (FR-003) MUST be made by the deterministic
  engine, never the LLM (constitution Principle III).

### Key Entities

- **RemediationRequest**: one finding plus its isolated sub-graph context, submitted for patch
  drafting.
- **RemediationProposal**: the drafted patch, its target file(s)/location(s), and its
  re-verification result (resolved / not resolved / could not verify).

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: For a finding with a genuinely localized fix, the context supplied to the LLM never
  includes more than the finding's own file plus its direct callers/callees/imports — verified by
  inspecting the context payload itself, not just the output.
- **SC-002**: Every remediation proposal is accompanied by a re-verification result (resolved /
  not resolved / could not verify); none are ever presented as "fixed" without that check having
  run.
- **SC-003**: Zero proposals are ever written directly to the scanned repository without a
  separate, explicit human action to apply them.

## Assumptions

- This feature depends on findings that already carry a full code-flow path (`001`'s FR-006 /
  User Story 3) — it cannot usefully isolate a sub-graph from a sink-only finding, so it cannot
  precede that work.
- The graph/IR this feature reads from is whatever taintscope's engine produces at the time this
  is built (constitution Principle I's shared IR) — this feature does not introduce its own
  separate graph representation or persisted graph database, contrary to the original proposal's
  Module A.
- Which LLM/orchestration mechanism is used is deliberately undecided here — a Principle II ADR
  decision for whenever this is scheduled, not fixed in this spec.

## Out of Scope

- Any automatic application or merging of a generated patch (constitution Principle III).
- Replacing or duplicating taintscope's own graph/IR architecture with a separate persisted
  "Graph Database" — see "Relationship to the original proposal" above.

# Feature Specification: CAPEC/ATT&CK Finding Annotation

**Feature Branch**: `002-capec-attack-annotation`

**Created**: 2026-09-03

**Status**: Backlog — Future Phase (not scheduled; not yet run through `/speckit-plan`)

**Input**: Follow-up discussion after `001-single-function-taint`: "can this be expanded to
cover all MITRE ATT&CK catalog items in scanning?" Resolved as out of scope for direct detection
— ATT&CK describes runtime adversary behavior, not static code weaknesses, so most of its ~200
techniques have no source-code-level manifestation at all. The in-scope alternative agreed on:
annotate findings taintscope already produces with the CAPEC attack patterns and ATT&CK
techniques MITRE's own published data says that weakness can enable.

## Why this is its own feature, not part of 001

This enriches whatever findings *any* detection phase already produces — Phase 1's
single-function findings today, Phase 2-4's cross-file/cross-module findings later. It adds no
new detection logic and doesn't depend on which roadmap phase (BETTER_SCANNER.md §5.7) produced
the underlying finding, so it's tracked as its own feature rather than folded into Phase 1's scope
or gated behind Phase 4's completion.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Understand real-world exploitation context for a finding (Priority: P1)

A security engineer triaging findings wants to see which real-world attack patterns and adversary
techniques a given code weakness could enable, so they can prioritize using the same MITRE ATT&CK
language their incident-response and threat-intel teams already use, without hand-maintaining
their own CWE-to-ATT&CK mapping.

**Why this priority**: this is the entire value of the feature — everything else exists to make
this trustworthy and consumable.

**Independent Test**: Take a finding for a CWE with a published MITRE CAPEC mapping (e.g.,
CWE-078), and confirm the output identifies the correct CAPEC attack pattern(s) and ATT&CK
technique(s), matching MITRE's own published relationship data exactly.

**Acceptance Scenarios**:

1. **Given** a finding for a CWE with at least one published CAPEC mapping, **When** the report
   is produced, **Then** the finding's output includes that CAPEC ID and its associated ATT&CK
   technique ID(s).
2. **Given** a finding for a CWE with no published CAPEC mapping, **When** the report is
   produced, **Then** no CAPEC/ATT&CK annotation is fabricated for it — it is simply omitted.

---

### User Story 2 - Consume annotations through a standard mechanism (Priority: P2)

A security engineer wants these annotations delivered through a mechanism their existing SARIF
tooling already understands, not a taintscope-proprietary field requiring custom parsing.

**Why this priority**: applies this project's own precedent (constitution Principle VI — native
taxonomy, no remap step) to a second taxonomy. Without it, this feature would reintroduce, for
CAPEC/ATT&CK, the exact remapping tax the project exists to eliminate for CWE.

**Independent Test**: Confirm the output declares CAPEC/ATT&CK as `supportedTaxonomies` and each
annotated finding references them via SARIF's standard `result.taxa` mechanism, not a custom
`properties` field.

**Acceptance Scenarios**:

1. **Given** an annotated finding, **When** its output is inspected, **Then** the CAPEC/ATT&CK
   reference appears via `result.taxa` and validates against the SARIF v2.1.0 schema.

---

### Edge Cases

- What happens when MITRE updates its CAPEC-to-ATT&CK relationship data after this feature ships?
  The mapping data MUST be refreshable (re-imported) without a code change — it is data, not
  logic.
- What happens when a CWE maps to more than one CAPEC pattern, or a CAPEC maps to more than one
  ATT&CK technique? All applicable mappings MUST be listed, not just the first found.
- What happens for a finding whose CWE is genuinely unmapped in MITRE's data (not all 9 of
  Phase 1's in-scope CWEs are guaranteed to have a CAPEC entry)? No annotation is emitted for that
  finding — this MUST NOT be treated as an error.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: System MUST associate each finding's CWE ID with its published CAPEC attack
  pattern ID(s), sourced from MITRE's own CWE-to-CAPEC relationship data.
- **FR-002**: System MUST associate each matched CAPEC ID with its published ATT&CK technique
  ID(s), sourced from MITRE's own CAPEC-to-ATT&CK relationship data.
- **FR-003**: System MUST NOT emit a CAPEC/ATT&CK annotation for a CWE with no published
  mapping — omission, never inference or a best-guess association.
- **FR-004**: System MUST expose annotations via SARIF's standard taxonomy mechanism
  (`supportedTaxonomies`, `result.taxa`), not a taintscope-proprietary output field.
- **FR-005**: Mapping data (CWE → CAPEC → ATT&CK) MUST be stored as versioned, refreshable data,
  not hardcoded per-rule logic, so a MITRE catalog update doesn't require a code change.
- **FR-006**: This feature MUST NOT claim or imply that taintscope detects ATT&CK techniques
  directly — the annotation documents a possible real-world exploitation path for an
  already-detected code weakness; it is not a new, independent detection capability.

### Key Entities

- **AttackMapping**: links one CWE ID to one CAPEC ID and one or more ATT&CK technique IDs,
  sourced from MITRE's published data, with a recorded data-source version/date so a mapping's
  provenance is auditable (FR-005, SC-002).

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: For every in-scope CWE with a published CAPEC/ATT&CK mapping, every finding for
  that CWE carries the correct annotation, verifiable directly against MITRE's published mapping
  data rather than hand-checked per finding.
- **SC-002**: An audit of annotated findings against MITRE's source data finds zero fabricated
  mappings — every annotation traces to a published MITRE relationship.
- **SC-003**: A security engineer can filter or group findings by ATT&CK technique using only
  standard, off-the-shelf SARIF tooling, without a taintscope-specific parser or lookup table.

## Assumptions

- This feature depends only on findings already existing — it has no dependency on Phase 2-4's
  cross-module work and could ship before or after them; it is orthogonal to the roadmap's
  analysis-depth axis (BETTER_SCANNER.md §5.7), not another rung on it.
- MITRE's CAPEC and ATT&CK catalogs are consumed as external, versioned data — the same pattern
  established for the `bsommers/synth` corpus (Technology & Tooling Constraints): imported, never
  vendored or hand-edited in this repository.
- Coverage is inherently and permanently partial: only the subset of ATT&CK techniques with a
  documented CAPEC-to-CWE chain back to a weakness taintscope actually detects will ever be
  annotated. This feature's success criteria do not require, and never will require, coverage of
  ATT&CK tactics with no code-weakness origin (most of Lateral Movement, Command and Control,
  Exfiltration, etc.) — see `FUTURE_TOOLS.md` for that explicitly separate, unscheduled idea.

## Out of Scope

- Detecting ATT&CK techniques via runtime or behavioral analysis (process, network, or telemetry
  observation). See `FUTURE_TOOLS.md` §1 — that is a different tool, not a future phase of
  taintscope, per the constitution's static-analysis-only non-goal.

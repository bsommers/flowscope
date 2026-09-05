# Feature Specification: Held-Out Evaluation Harness

**Feature Branch**: `006-evaluation-harness`

**Created**: 2026-09-05

**Status**: Draft

**Input**: User description: "Evaluation harness against a held-out, real-world CVE-derived
dataset, per BETTER_SCANNER.md Section 6 (Evaluation Methodology) and Section 5.7's roadmap
discipline ('each phase should be independently shippable and evaluated before the next
begins')." Phases 0-3 have shipped (`001-single-function-taint`,
`004-intrafile-function-summaries`, `005-cross-file-interprocedural-taint`) but have only ever
been measured against the `bsommers/synth` smoke corpus and flowscope's own hand-written
fixtures — never against the primary held-out benchmark BETTER_SCANNER.md §6 calls for. This
feature closes that gap and must remain usable, unmodified, through Phase 4 (cross-module) and
Phase 5 (cross-service/cross-language), which are next on the roadmap but not yet spec'd.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Measure real-world detection accuracy on held-out code (Priority: P1)

A project maintainer wants to know, for a given shipped roadmap phase, how well flowscope
actually finds real vulnerabilities and avoids false alarms on real-world code it was never tuned
against — not just the synth smoke corpus or flowscope's own hand-written fixtures — so that a
"phase is shippable" claim is backed by evidence instead of resting on the fixture suite alone.

**Why this priority**: This is the entire point of the feature and the primary evaluation method
BETTER_SCANNER.md §6 calls for. Nothing else in this feature has value without it.

**Independent Test**: Run the harness against a built flowscope binary and a held-out,
CVE-derived dataset, and confirm it reports precision, recall, and F1 computed by comparing
flowscope's own findings output against the dataset's ground-truth labels.

**Acceptance Scenarios**:

1. **Given** a held-out dataset of labeled vulnerable and non-vulnerable code samples that were
   never used to design flowscope's detection rules, **When** the harness is run against a built
   flowscope binary, **Then** it reports precision, recall, and F1 for that run.
2. **Given** a labeled sample the dataset marks as vulnerable for a CWE flowscope's rule set
   covers, **When** flowscope's findings output for that sample contains a matching finding,
   **Then** the harness counts it as a true positive contributing to recall.
3. **Given** a labeled sample the dataset marks as vulnerable for a CWE flowscope's rule set
   covers, **When** flowscope's findings output contains no matching finding, **Then** the
   harness counts it as a false negative.
4. **Given** two runs of the harness against the same flowscope build and the same pinned dataset
   version, **When** their reports are compared, **Then** they report identical metrics
   (deterministic scoring, mirroring flowscope's own determinism principle).

---

### User Story 2 - See the false-positive rate on validated-safe code specifically (Priority: P2)

A maintainer wants the false-positive rate on code the dataset marks as safe reported as its own
number, distinct from overall precision, because a scanner that is noisy specifically on clean
code erodes trust differently than one that merely misses some vulnerabilities.

**Why this priority**: Overall precision blends true and false positives across the whole set and
can hide a safe-code noise problem. BETTER_SCANNER.md §6 explicitly calls this out as its own
tracked metric (synth's own SC-006 discipline, applied here). Ranked below User Story 1 because it
refines the accuracy picture Story 1 already establishes rather than standing alone.

**Independent Test**: Run the harness against only the held-out dataset's safe/non-vulnerable
samples and confirm a distinct false-positive-rate metric is reported apart from overall
precision, recall, and F1.

**Acceptance Scenarios**:

1. **Given** a held-out sample labeled safe/non-vulnerable for a given CWE, **When** flowscope
   reports any finding of that CWE on that sample, **Then** the harness counts it as a false
   positive contributing to that CWE's safe-code false-positive rate, reported separately from
   overall precision.
2. **Given** two evaluation reports for two different flowscope builds against the same dataset
   version, **When** the newer build produces fewer safe-code false positives than the older one,
   **Then** the newer report's false-positive rate is visibly lower than the older report's.

---

### User Story 3 - Detect performance regressions as scanned input grows (Priority: P2)

A maintainer wants to see wall-clock time and memory usage as a function of input size after each
evaluation run, and be told when a run's scaling behavior is worse than a previously recorded run,
so that a detection-accuracy improvement that quietly makes the scanner unusably slow on large
input is caught rather than shipped unnoticed.

**Why this priority**: BETTER_SCANNER.md §6 explicitly states a scaling regression is itself a
finding, not just a performance nit. Ranked alongside Story 2 because both refine what "this phase
is trustworthy" means once Story 1 already shows the phase detects things correctly.

**Independent Test**: Run the harness against held-out samples of varying size and confirm it
reports wall-clock time and peak memory for each, and separately flags any run whose growth is
worse than a previously recorded run.

**Acceptance Scenarios**:

1. **Given** held-out samples of increasing size evaluated in the same run, **When** the harness
   completes, **Then** it reports wall-clock time and peak memory for each, ordered by size.
2. **Given** a previously recorded run's scaling numbers, **When** a new run's wall-clock or
   memory growth is worse for any size class, **Then** the harness surfaces this distinctly from
   the accuracy metrics, rather than requiring the maintainer to manually compare raw numbers.

---

### User Story 4 - Compare metrics across roadmap phases without re-tooling (Priority: P3)

A maintainer wants to run the exact same harness, unmodified, after every future roadmap phase
ships (Phase 4 cross-module, Phase 5 cross-service/cross-language, and beyond) and get a report in
the same shape every time, so that phases can be compared to each other and the "evaluated before
the next begins" roadmap discipline (BETTER_SCANNER.md §5.7) doesn't require rebuilding the
evaluation tooling each time.

**Why this priority**: This is a property of how the harness is built and used over time rather
than something with value in a single run — it only pays off once at least two phases' recorded
results exist to compare, so it depends on User Story 1 already existing at two different points
in time.

**Independent Test**: Run the harness against two different flowscope builds (representing two
roadmap phases) over the same held-out dataset without changing the harness itself, and confirm
both runs produce reports in a directly comparable shape.

**Acceptance Scenarios**:

1. **Given** a flowscope build from an earlier roadmap phase and a build from a later phase,
   **When** the harness is run against each using the same held-out dataset version and no changes
   to the harness itself, **Then** both runs produce metrics in the same reportable shape, directly
   comparable to each other.
2. **Given** a newly released roadmap phase, **When** a maintainer wants to record that phase's
   evaluation, **Then** no changes to the harness are required to do so.

---

### Edge Cases

- What happens when the held-out dataset includes a CWE class flowscope's current rule set
  doesn't detect at all? It must not be silently miscounted as a miss — the report distinguishes
  "not covered by flowscope's current rule set" from "attempted and missed."
- What happens when a held-out sample fails to parse? It is counted as neither a true positive
  nor a clean pass — reported as its own parse/coverage-gap outcome, not silently dropped from the
  totals (mirroring flowscope's own per-file error isolation).
- What happens when the held-out dataset itself contains a labeling error (a known risk —
  BETTER_SCANNER.md §6's caution about BigVul's ~25% label-accuracy problem)? Detecting a bad
  label is out of the harness's own control; the harness reports what the dataset's labels say,
  and the primary mitigation is dataset choice (CVEfixes preferred, BigVul avoided as a primary
  source of truth), not runtime logic inside the harness.
- What happens when the pinned held-out dataset version changes between two runs (mirroring the
  existing `bsommers/synth` external-dependency precedent)? Both runs must record which dataset
  version they used, and must never be presented as directly comparable without that being
  visible.
- What happens if a held-out false negative motivates someone to add or tune a flowscope detection
  rule using the held-out answer directly? This is out of the harness's technical control to
  prevent — it is a process discipline (see Assumptions), the same way the project's broader
  anti-overfitting stance already is.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The harness MUST run a built flowscope binary against a held-out, real-world
  CVE-derived dataset of labeled vulnerable and non-vulnerable source samples that were never
  consulted while designing flowscope's detection rules.
- **FR-002**: The harness MUST compute and report precision, recall, and F1 comparing flowscope's
  findings output to the held-out dataset's ground-truth labels, both overall and broken down per
  CWE class flowscope's rule set covers.
- **FR-003**: The harness MUST compute and report a false-positive rate specifically on the
  held-out dataset's validated-safe (non-vulnerable) samples, distinct from and reported alongside
  precision, recall, and F1.
- **FR-004**: The harness MUST measure and report wall-clock time and memory usage as a function
  of scanned input size, using held-out samples (or additional scaling inputs matched to the
  held-out set's characteristics) of varying size.
- **FR-005**: The harness MUST flag when a run's scaling behavior (wall-clock or memory growth) is
  worse than a previously recorded run, surfaced distinctly from the accuracy metrics.
- **FR-006**: The harness MUST be runnable, unmodified, against any future flowscope build —
  including but not limited to Phase 4 and Phase 5 roadmap phases — and MUST NOT encode
  assumptions specific to any one phase's detection depth, since it scores flowscope's external
  findings output rather than depending on its internals.
- **FR-007**: The harness MUST treat the held-out dataset as an external, pinned, read-only
  dependency — referenced by a pinned commit or version and fetched externally — and MUST NOT
  vendor or copy it into the flowscope repository, mirroring how the `bsommers/synth` corpus is
  already handled.
- **FR-008**: Every evaluation report MUST record which pinned dataset version produced it, so
  that two reports are never compared without that being visible.
- **FR-009**: For every held-out sample, the harness MUST classify the outcome as exactly one of:
  true positive, false negative, false positive, true negative, parse/coverage gap, or
  CWE-class-not-covered — never collapsing an uncovered-CWE or parse-failure sample into a plain
  miss or a plain clean result.
- **FR-010**: Evaluation report output MUST be structured so that one run's results can be
  mechanically compared against another run's results, not only read by a person.
- **FR-011**: The harness MUST NOT feed held-out results back into flowscope's detection rules or
  summary heuristics automatically — it is a scoring/reporting tool only, with no path that writes
  to or generates flowscope's rule definitions.

### Key Entities

- **Held-Out Dataset**: An external, pinned, versioned collection of real-world source samples
  labeled vulnerable (with a CWE and location) or safe, drawn from CVEfixes (preferred) with
  DiverseVul/PrimeVul as supplements; never consulted while designing flowscope's rules, never
  vendored into the repository.
- **Evaluation Run**: One execution of the harness against one flowscope build and one pinned
  dataset version, producing a report of accuracy and performance metrics tied to that specific
  (build, dataset version) pair.
- **Sample Outcome**: The per-sample classification result of comparing flowscope's finding(s) for
  one held-out sample against that sample's ground-truth label — one of true positive, false
  negative, false positive, true negative, parse/coverage gap, or CWE-not-covered.
- **Scaling Measurement**: An (input size, wall-clock time, peak memory) data point collected
  during a run, used to detect performance regressions across runs.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: After any roadmap phase ships, a maintainer can obtain precision, recall, and F1 for
  that phase's flowscope build on the held-out dataset without writing any new one-off scoring
  code.
- **SC-002**: The false-positive rate on validated-safe held-out samples is visible as its own
  number, distinguishable from overall precision, in every evaluation report.
- **SC-003**: A maintainer can tell, from an evaluation report alone, whether the current build's
  performance scaling is better than, the same as, or worse than the previously recorded run,
  without manually reading raw timing logs.
- **SC-004**: The same harness, unmodified, produces a valid report for a flowscope build from any
  roadmap phase, including phases not yet designed at the time the harness was built (verified
  retroactively once Phase 4 ships).
- **SC-005**: Every evaluation report is attributable to the exact dataset version used, with no
  ambiguity about whether two reports are comparable.
- **SC-006**: No held-out sample's outcome is silently excluded from a report — every sample in
  the dataset maps to exactly one of the defined sample outcomes.

## Assumptions

- Scope is Python only for this feature, matching flowscope's currently supported language
  frontend — held-out samples in other languages are excluded from scoring until flowscope itself
  supports them.
- CVEfixes is the default/primary held-out dataset per BETTER_SCANNER.md §6; DiverseVul and
  PrimeVul may supplement it; BigVul is excluded as a primary source of truth given its documented
  ~25% label-accuracy problem — the harness does not attempt to detect this on its own; dataset
  choice is the mitigation.
- "Held-out" means the dataset is external and was not examined while writing any existing
  flowscope detection rule or summary heuristic. This is a one-time discipline commitment already
  reflected in the project's anti-overfitting stance, not something this harness enforces
  mechanically at runtime (see FR-011 and its related edge case).
- The harness scores flowscope's existing CWE rule classes only, matching whatever CWE IDs
  flowscope's rule set covers at the time of each run; it does not require flowscope to detect CWE
  classes outside its current scope, and correctly reports those as "not covered" rather than as
  misses.
- This feature does not implement Phase 4 (cross-module) or Phase 5 (cross-service) detection
  itself, nor `specs/002-capec-attack-annotation` or `specs/003-ai-remediation-coordinator` — it is
  independent of, and neither blocks nor depends on, any of those.
- "Never vendored" for the held-out dataset follows the same pattern as the existing
  `bsommers/synth` dependency: pinned by commit or version, fetched externally, excluded from
  version control.
- The exact mechanics of matching a chosen dataset's ground-truth labels to a specific flowscope
  finding (i.e., what counts as "the same" vulnerability) is an implementation decision left to
  planning, not fixed by this spec.

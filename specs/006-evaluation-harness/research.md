# Phase 0 Research: Held-Out Evaluation Harness

Resolves every open technical question implied by `spec.md` and its Technical Context before
Phase 1 design. Each item: Decision, Rationale, Alternatives considered.

## 1. Harness implementation language

**Decision**: Python 3, as its own component separate from the Rust scanner core. Full scoring
and rationale in `decisions/0004-evaluation-harness-language.md` (new ADR required by constitution
Principle II, since this is a new, standalone component).

**Alternatives considered**: Rust (rejected — would add a new SQLite dependency for a component
with no Principle III determinism obligation or performance requirement of its own to justify it);
shell scripting (rejected — poor fit for structured statistics/report generation).

## 2. Held-out dataset acquisition and pinning

**Decision**: The harness never downloads or fetches the dataset itself. It accepts a
`--dataset` path to an already-obtained, local copy (a CVEfixes SQLite file, or a DiverseVul/
PrimeVul JSON Lines file) and a required `--dataset-version` label the caller supplies (e.g. a
Zenodo record/version string or a file checksum) that gets stamped into every report (FR-008).
Obtaining the dataset (downloading a CVEfixes release, cloning DiverseVul/PrimeVul's own
repository) is a one-time, manual prerequisite documented in `quickstart.md` — exactly the same
shape as the existing `bsommers/synth` prerequisite (README "Relationship to synth"): external,
pinned, read-only, never vendored into this repository (FR-007).

**Rationale**: avoids adding network/HTTP dependencies to the harness for a one-time setup step;
keeps dataset content fully under the caller's control so two people running the harness against
"the same" dataset version are actually running it against byte-identical data; mirrors this
project's one existing external-dependency precedent instead of inventing a new pattern.

**Alternatives considered**: the harness auto-downloads the dataset on first run — rejected, adds
a new dependency class (HTTP client) and a new failure mode (network access in what should be a
deterministic-as-possible scoring step) for a step that only needs to happen once per machine.

## 3. Sample granularity: whole changed file, not an isolated function snippet

**Decision**: For each qualifying CVE fix (below), the harness materializes the *whole content* of
each Python file the fix commit changed — both its pre-fix and post-fix state — rather than
extracting just the fixed method's isolated source text.

**Rationale**: flowscope's engine analyzes whole files (and, for Phase 2/3, whole scanned
directories) — an isolated function snippet has no surrounding imports, sibling functions, or
importable module shape, which would silently cap this harness at only ever exercising Phase 1's
single-function detection, never Phase 2's same-file composition or Phase 3's cross-file
composition, even though FR-006/SC-004 require the harness to remain meaningful across every
future phase. Using whole-file (and, when a fix commit touches more than one Python file in the
same directory, whole-file-set) content lets the same held-out corpus exercise Phase 1, 2, and 3
today, and Phase 4/5 later, without a harness change — directly serving User Story 4.

**Alternatives considered**: isolated method-level snippets (CVEfixes' own `method_change` table,
or DiverseVul/PrimeVul's native shape) — rejected as the default because it would understate
recall for every phase past Phase 1 and give no signal at all on cross-function/cross-file
composition, the exact capability Phases 2-3 already shipped and Phase 4-5 will extend. Kept as
the *only* available shape for DiverseVul/PrimeVul specifically (see item 4) since those datasets
don't preserve whole-file/commit context — accepted as a known limitation of those two supplemental
sources, not of the harness's design.

## 4. Ground-truth extraction and vulnerable/safe pairing

**Decision**:

- **CVEfixes** (primary source, SQLite): for each row joining `fixes` → `commits` → `file_change` →
  `cwe_classification` where (a) the classified CWE is one of flowscope's currently covered classes
  (item 6) and (b) the changed file's extension is `.py`, the harness materializes a **paired**
  sample: the file's pre-fix content as a **vulnerable sample** (labeled with that CWE and the
  fix diff's changed-line range), and the same file's post-fix content as the corresponding
  **safe sample** at the same location. This paired-by-construction shape is exactly what User
  Story 1 (detect the vulnerable side) and User Story 2 (don't flag the safe side) both need from
  one ingestion pass, and mirrors the paired vulnerable/sanitized-variant convention flowscope's
  own hand-written fixtures already use.
- **DiverseVul / PrimeVul** (supplements, JSON Lines): each record's `func`/equivalent field
  becomes a sample, `target`/equivalent label of 1 → vulnerable sample (CWE from the record's own
  field, when present and one of flowscope's covered classes), `target` 0 → safe sample. These
  records are already isolated functions with no reconstructable file context, so — per item 3 —
  samples from these two sources are the accepted exception to the whole-file rule; a record with
  no CWE field, or a CWE field not among flowscope's covered classes, is skipped, not guessed at.

**Rationale**: uses each dataset's actual native shape rather than forcing an artificial common
format; CVEfixes' commit-level structure is what makes item 3's whole-file approach possible at
all, while DiverseVul/PrimeVul's flat function-corpus shape is preserved as-is since there's no
richer context to reconstruct.

**Alternatives considered**: normalizing all three sources to method-level snippets for
consistency — rejected, it would throw away CVEfixes' richer, already-available file-level context
for no benefit (see item 3).

## 5. Matching a flowscope finding to a ground-truth label

**Decision** (full rule in `contracts/sample-outcome-classification.md`): a vulnerable sample is a
**true positive** for its labeled CWE if flowscope's findings output contains a finding with a
matching `ruleId` whose code-flow *sink* step (the step whose message text begins with `sink:` —
the existing, already-stable convention every rule's output uses) reports a file matching the
sample's file and a line within the labeled changed-line range, widened by a fixed ±3-line
tolerance (diff line numbers can drift by a line or two from blank-line/comment-only edits without
changing which logical statement is the sink). No such finding → **false negative**. A safe sample
is a **true negative** for a given CWE if flowscope reports zero findings of that CWE anywhere in
the sample's file (a coarser, file-wide check — not line-scoped — since the fix's whole point is
that the vulnerable construct no longer exists anywhere in the post-fix file, so any same-CWE
finding anywhere in it is a genuine false alarm, not merely a wrong-line match). Any such finding →
**false positive**.

**Rationale**: a fixed small tolerance window is simple, auditable, and avoids both spurious exact-
line mismatches and over-wide fuzzy matching that would silently inflate recall; file-wide matching
for the safe side is deliberately stricter than line-scoped matching would be, which is the
correct direction to err for a false-positive metric this feature exists to hold flowscope
accountable to.

**Alternatives considered**: exact-line-only matching (rejected — too brittle against
CVEfixes' recorded diff-line noise, would understate recall); a learned/fuzzy text-similarity
match (rejected — reintroduces exactly the kind of non-deterministic, unauditable scoring step
Principle III's spirit warns against, even though this component sits outside Principle III's
literal scope).

## 6. Enumerating which CWE classes flowscope currently covers

**Decision**: the harness enumerates coverage by reading `rules/python/cwe-*.yaml` from the
flowscope checkout it's evaluating (one file per covered CWE, already flowscope's own loading
convention — `rules::load_rules`) rather than hardcoding a CWE list or requiring a new flowscope
CLI flag. A dataset sample whose labeled CWE has no corresponding rule file is classified
**CWE-not-covered** (FR-009), not silently skipped or counted as a miss.

**Rationale**: zero new flowscope surface required; automatically stays correct as future phases
or unrelated changes add/remove rule files, satisfying FR-006's "no phase-specific assumptions"
requirement for free.

**Alternatives considered**: a new `flowscope --list-rules` flag — rejected as unnecessary added
surface on the scanner core for something already fully readable from its existing rule-file
layout.

## 7. Wall-clock and memory measurement

**Decision**: the harness invokes the flowscope binary as a subprocess per scanned unit (one
held-out sample, or a batch bucketed by size — see item 8), timing it with a monotonic clock
around the call and reading peak resident memory of that child process via the platform's standard
resource-usage accounting after it exits. Both numbers are recorded per size bucket in the report.

**Rationale**: measures flowscope exactly as a real user would invoke it — no instrumentation
inside the Rust binary itself, no new flowscope feature. Matches the existing plan precedent
(Phase 1-3's `PERFORMANCE.md`/plan.md Target Platform notes) of treating Linux as the primary CI
target for this kind of measurement.

**Alternatives considered**: adding internal timing/memory instrumentation to flowscope itself —
rejected, out of scope for a scoring/reporting feature and would couple the engine to the harness.

## 8. Size buckets for scaling measurement and regression detection

**Decision**: held-out samples materialized in item 3/4 are grouped into a small number of size
buckets by total lines of code (e.g., an order-of-magnitude split — the exact bucket boundaries are
an implementation detail, not fixed by this research), and the harness times a scan of each
bucket. A new report is compared, bucket-by-bucket, against a caller-supplied `--baseline`
report (defaulting to the most recently committed report under `eval/results/` for the same
dataset version, when one exists); a bucket's wall-clock or peak memory exceeding the baseline's
by more than a fixed default tolerance (20%, overridable via a flag) is recorded as a **scaling
regression** in the report, distinct from and never mixed into the accuracy metrics (FR-005).

**Rationale**: a fixed percentage tolerance is simple and auditable, and directly satisfies FR-005
and SC-003 without requiring statistical machinery (confidence intervals, repeated-run variance
modeling) disproportionate to this feature's scope; defaulting the baseline to the latest committed
report makes the common case ("did the phase I just built regress performance") a zero-argument
comparison.

**Alternatives considered**: a fixed absolute-time SLA (e.g. "must scan under 5s") — rejected, no
such fixed SLA exists anywhere else in this project's constitution or plans (Phase 1-3's own plans
explicitly state "no fixed numeric SLA... tracked per constitution's Development Workflow and
Quality Gates section" instead), so introducing one here would be new, unjustified policy.

## 9. Report storage and cross-phase comparability

**Decision**: every evaluation run writes a single structured JSON report (schema in
`contracts/evaluation-report-schema.md`) to `eval/results/`, named to include the dataset version
and the flowscope build identifier (its `--version` output) it was run against, and this directory
is committed to the repository — small, dataset-content-free summary files, consistent with the
constitution's Development Workflow guidance to commit durable planning/evaluation artifacts rather
than leave them in ephemeral state, and directly enabling User Story 4's "compare phases without
re-tooling" by making every past phase's report a plain file already sitting in version control.

**Rationale**: gives every future roadmap phase a zero-setup comparison baseline (item 8) and a
durable, reviewable record of "was this phase's evaluation actually run," satisfying the
constitution's Development Workflow gate that no phase may start while the prior phase's held-out
metrics are outstanding.

**Alternatives considered**: an external results database or dashboard — rejected as
disproportionate machinery for a project at this stage; a git-committed JSON file is sufficient and
consistent with how this project already treats every other durable artifact (ADRs, plans).

## 10. Held-out corpus and the anti-overfitting boundary (FR-011)

**Decision**: the harness's own codebase (`eval/`) contains no code path that writes to
`rules/python/` or any other flowscope detection-logic source file, and its own test suite
(pytest, ADR 0004) is built exclusively against small synthetic fixtures the harness's own tests
construct — never against a real CVEfixes/DiverseVul/PrimeVul sample — so that the held-out
dataset's actual content is never read by anything other than a human running an evaluation report
by hand.

**Rationale**: directly operationalizes FR-011 and constitution Principle IV's "no rule or
heuristic may be tuned by looking at held-out answers" as a structural property of the codebase
(no code path exists to do the forbidden thing), not merely a documented promise.

## 11. Rule-directory resolution is independent of the caller's working directory

**Decision** (found during implementation, not anticipated in the original Phase 0 pass):
flowscope's own default rule-loading path (`src/cli/mod.rs`'s `default_rules_dir`) resolves
`rules/python` relative to the *scanned process's* current working directory, not the binary's
location. Since the harness invokes flowscope from wherever it itself is run (typically `eval/`,
not the repository root), `eval/flowscope_runner.py` pins `FLOWSCOPE_RULES_DIR` explicitly to
`<this checkout>/rules/python` on every invocation (`scan` and `scan_with_rusage` alike), rather
than relying on the subprocess's inherited CWD.

**Rationale**: without this, every harness invocation from any directory other than the flowscope
repository root fails outright ("failed to load detection rules"), which is the common case, not
an edge case, for a component that lives in `eval/` and is documented (`eval/README.md`) to be run
as `python3 eval/harness.py ...` or `cd eval && python3 -m pytest`.

**Scope note**: this assumes the flowscope binary under evaluation was built from the same
checkout the harness itself lives in — true for every user story's Independent Test, including
User Story 4's two-binaries case (two builds of the same repository, just different commits/
copies), since no roadmap phase to date has changed `rules/python/`'s file set. A genuine
cross-repository evaluation (a flowscope binary built from a different checkout than the one the
harness reads `rules/python/` from) is out of this feature's scope.

**Alternatives considered**: requiring the caller to `cd` into the flowscope repo root before
invoking the harness — rejected, it would silently break the moment someone runs the harness the
documented way (`eval/README.md`'s own usage example), and is exactly the kind of environment-
dependent fragility Principle III's determinism spirit warns against even outside its literal
scope (the same reasoning `contracts/harness-cli-interface.md`'s Determinism section already
applies to this component).

## 12. Resolving tasks.md T037: the unpaired-safe-sample target-CWE fallback

**Decision**: DiverseVul/PrimeVul ingestion uses the already-implemented shortcut — every ingested
sample, vulnerable or safe, must carry its own explicit CWE from the dataset record itself (item
4's `_extract_cwe`); a safe record with no CWE field is skipped entirely, never checked against
every covered CWE. `eval/ingest/diversevul.py` and `eval/ingest/primevul.py` return a flat
`list[tuple[ExtractedSample, str]]` — `(sample, target_cwe)` pairs — the same shape
`eval/harness.py` normalizes CVEfixes' paired output into internally (`_normalize_samples`), so
the harness's classification loop is a single, format-agnostic pass over `(sample, cwe)` pairs
regardless of which ingester produced them.

**Rationale**: `contracts/sample-outcome-classification.md`'s originally-described fallback for an
unpaired safe sample — "every covered CWE class flowscope covers is checked in turn" — would
multiply every CWE-less DiverseVul/PrimeVul safe record's presence in a report ninefold (one
classification per covered CWE) with no dataset-level signal backing any of those extra checks
beyond the first. Since these two sources are explicitly supplements, not the primary evaluation
source (item 4, constitution Principle IV), the simpler, already-implemented behavior is the
right default: report exactly what the dataset actually asserts, nothing inferred on top of it.

**Consequence, disclosed**: a DiverseVul/PrimeVul dataset whose safe (`target: 0`) records
generally omit a `cwe` field — plausible, since "not vulnerable" doesn't imply "not vulnerable to
CWE-X specifically" — will contribute few or no safe samples from these two sources, leaning User
Story 2's safe-code false-positive rate more heavily on whatever CVEfixes pairs are also in the
same run. This is an accepted, documented limitation of treating these two sources as supplements
rather than a primary source, not a bug.

**Alternatives considered**: the full "check every covered CWE" fallback from the original
contract wording — rejected for now per the rationale above; revisit specifically if DiverseVul or
PrimeVul is ever promoted from a supplemental to a primary evaluation source, at which point the
ninefold report-volume cost becomes worth paying for the completeness it buys.

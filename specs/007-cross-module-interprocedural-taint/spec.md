# Feature Specification: Cross-Module Interprocedural Taint via a Workspace-Aware Naming Environment

**Feature Branch**: `007-cross-module-interprocedural-taint`

**Created**: 2026-09-05

**Status**: Draft

**Input**: User description: "Phase 4" — Phase 4 of the flowscope roadmap (BETTER_SCANNER.md
§5.7): cross-module, same-language interprocedural taint detection, extending Phase 3's cross-file
naming environment (`005-cross-file-interprocedural-taint`) from "files within one directory tree"
to "packages within one user-owned workspace." Scope is deliberately bounded to the user's own
multiple installable Python packages (e.g., a monorepo with `packages/app/` and `packages/utils/`)
that the user explicitly points flowscope at together — an import into a third-party/installed
dependency (site-packages, a virtual environment) remains unresolved, exactly like Phase 3's
existing external-import default. This preserves the project's established philosophy — never
resolve into code the user didn't ask to scan, never guess an ambiguous resolution — and avoids
the performance, noise, and supply-chain-scanning-scope concerns of resolving into arbitrary
installed dependencies (a considered, settled boundary, not an oversight).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Flag taint that crosses a package boundary within one workspace (Priority: P1)

A security engineer scans a multi-package workspace — for example, an `app` package and a
`utils` package, each independently installable, developed together in one repository — and wants
a finding when untrusted data reaches a dangerous operation even when the source and the sink are
split across those packages, connected by a real Python package import (an absolute import naming
the other package, or a relative import that functionally crosses package boundaries via a shared
namespace).

**Why this priority**: Phase 3 only resolves an import when its target is one of the current
scan's own input *files* in one directory tree. A monorepo organized as several independently
installable packages — a common, realistic project shape BETTER_SCANNER.md §5.7 names as this
project's stated ultimate goal — has exactly the same false-negative gap Phase 3 closed for
same-directory files, now one level up. Every same-file and same-directory flow Phase 2/3 already
catch has a cross-package sibling this phase exists to close.

**Independent Test**: Run the scanner against a workspace of two package roots scanned together in
one invocation, where one package imports and calls a function from the other via a real package
import, and that function performs a dangerous operation on (or returns tainted data derived from)
its argument, and confirm a finding is reported identifying the true source-to-sink flow spanning
both packages.

**Acceptance Scenarios**:

1. **Given** a workspace of two package roots scanned together, where one package's module does
   `from other_package.helpers import run_ping` and passes untrusted data into it, which reaches a
   dangerous operation, **When** the scanner analyzes the workspace, **Then** it reports a finding
   whose path spans both packages.
2. **Given** a package whose `__init__.py` re-exports a name defined in one of its own submodules
   (e.g. `utils/__init__.py` containing `from .helpers import run_ping`), and another workspace
   package that imports that name directly from the package (`from utils import run_ping`),
   **When** untrusted data flows through it to a dangerous operation, **Then** the scanner reports
   a finding resolving through the re-export to the actual definition.
3. **Given** two workspace packages sharing a common namespace (a namespace package split across
   package roots), where a relative import in one functionally resolves into the other, **When**
   untrusted data flows across that import to a dangerous operation, **Then** the scanner reports
   a finding spanning both packages.
4. **Given** an import of a function in another workspace package that is never actually reached
   by untrusted data, **When** the scanner analyzes the workspace, **Then** it reports no finding
   for that import.
5. **Given** a chain of imports spanning three or more workspace packages, **When** untrusted data
   flows through the whole chain to a dangerous operation in the last package, **Then** the
   scanner reports a finding whose path spans all of them — the same any-depth transitive
   composition Phase 2/3 already guarantee, now extended across package boundaries.

---

### User Story 2 - Don't flag flows a same-workspace sanitizer already neutralizes (Priority: P2)

A security engineer wants the scanner to recognize when a function in one workspace package fully
sanitizes untrusted data it receives from another workspace package, so that code which only ever
uses that function's sanitized output is not flagged — the same false-positive discipline Phase 3
already applies across a file boundary, now extended across a package boundary.

**Why this priority**: Direct cross-package analog of Phase 3's User Story 2 and the project's
founding false-positive motivation (BETTER_SCANNER.md §1.2). Ranked below User Story 1 for the
same reason Phase 3's own precision story was ranked below its detection story: a scanner with no
cross-package detection at all has nothing yet to be over-precise about.

**Independent Test**: Run the scanner against a workspace where a function in one package fully
sanitizes untrusted data received from another package before returning it or using it, and
confirm no finding is reported for the importing package's use of that function.

**Acceptance Scenarios**:

1. **Given** a function in one workspace package that fully sanitizes an untrusted argument from
   another package before using it in what would otherwise be a dangerous operation, **When** the
   scanner analyzes the workspace, **Then** it reports no finding for that call.
2. **Given** a function in one workspace package that fully sanitizes an untrusted argument before
   returning it, and a caller in another workspace package that uses only that sanitized return
   value in a dangerous operation, **When** the scanner analyzes the workspace, **Then** it
   reports no finding.
3. **Given** a cross-package function that sanitizes one of two parameters but not the other, and
   a caller that passes untrusted data into the unsanitized parameter which the callee then uses
   in a dangerous operation, **When** the scanner analyzes the workspace, **Then** it reports a
   finding.

---

### User Story 3 - See the full path across package boundaries (Priority: P3)

A security engineer investigating a cross-package finding wants to see every step data took, in
true order, including which package, file, and function each step occurred in, so they can judge
whether it's real without manually opening every package and tracing the imports by hand.

**Why this priority**: Continues Phase 3's own User Story 3 explainability goal, but only has
something new to show once User Story 1 produces cross-package findings at all.

**Independent Test**: Take a finding produced by User Story 1's first acceptance scenario and
confirm the report's path includes, for every step, its package, file, and function, in true
execution order.

**Acceptance Scenarios**:

1. **Given** a finding whose source and sink are in different workspace packages, **When** the
   finding's path is inspected, **Then** every step identifies its package, file, and function, in
   order, with no step omitted.
2. **Given** a finding entirely within one package (whether single-function, same-file, or
   same-package cross-file per Phase 1-3), **When** the finding's path is inspected, **Then** it
   is unaffected by this feature and matches Phase 3's existing behavior.

---

### Edge Cases

- What happens when an import's target is ambiguous across two workspace packages (both could
  plausibly satisfy it)? Treated as unresolved, never guessed — the same discipline Phase 3's
  FR-004 already applies to an ambiguous same-directory import.
- What happens when two workspace packages import from each other (a cross-package import cycle)?
  The scanner must not loop indefinitely or crash, mirroring Phase 3's own same-scan import-cycle
  handling.
- What happens when an import names a package that is not part of the specified workspace (a
  third-party/installed dependency, or simply a package the user didn't include)? Treated exactly
  like Phase 3's existing unresolved-call case — never a coverage gap (this feature's settled
  scope boundary, see Input above).
- What happens when a package's `__init__.py` re-exports a name that is itself re-exported one
  level further (a re-export chain more than one level deep)? The scanner resolves through the
  full chain, or falls back to unresolved — never guessed partway through.
- What happens when only one workspace package is scanned, without its siblings included in the
  same invocation? The scanner behaves identically to Phase 3's existing single-directory-tree
  scan of that package alone (FR-014).

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: System MUST detect a taint flow in which untrusted data is passed as an argument
  from one workspace package to a function it imports from another workspace package, reaching a
  dangerous operation inside that imported function — including chains through further imports of
  any depth, spanning any number of workspace packages.
- **FR-002**: System MUST detect a taint flow in which a function in one workspace package (or a
  chain of such functions, across any number of packages) returns untrusted data unmodified, and a
  caller in another workspace package uses that returned value in a dangerous operation.
- **FR-003**: System MUST recognize when a function in one workspace package fully sanitizes
  untrusted data it receives from another workspace package — whether used internally or
  returned — so that callers relying only on the sanitized result are not flagged.
- **FR-004**: System MUST resolve an absolute import naming another package in the specified
  workspace to the specific function it defines, including following that package's own
  `__init__.py` re-export of a name defined in one of its submodules, through the full re-export
  chain.
- **FR-005**: System MUST resolve a relative import that functionally crosses from one workspace
  package into a sibling package sharing a common namespace, when both are part of the specified
  workspace.
- **FR-006**: System MUST NOT guess a resolution when more than one package in the specified
  workspace could plausibly satisfy the same import — such an import falls through to Phase 3's
  existing unresolved-import handling, unchanged.
- **FR-007**: System MUST evaluate each cross-package call site independently, using that call
  site's actual arguments, consistent with Phase 2/3's existing per-call-site independence.
- **FR-008**: System MUST handle workspace packages that import from each other, directly or in a
  cycle, without failing to terminate or crashing the scan.
- **FR-009**: When the scanner cannot complete cross-package analysis for a function or import
  chain within its complexity bounds, it MUST report an explicit, distinguishable coverage-gap
  finding for the affected function, consistent with and extending Phase 2/3's existing
  coverage-gap mechanism to the cross-package scope.
- **FR-010**: An import that cannot be resolved to exactly one package/file within the specified
  workspace — because it targets a dependency outside the workspace, or because more than one
  workspace package plausibly matches (FR-006) — MUST continue to be handled exactly as Phase 3
  already handles an unresolved call today, unchanged by this feature — never a coverage gap.
- **FR-011**: Findings produced entirely within a single package (whether single-function,
  same-file, or same-package cross-file per Phase 1-3) MUST continue to match Phase 3's existing
  behavior unchanged by this feature.
- **FR-012**: Every finding whose source and sink are in different workspace packages MUST report
  an ordered, complete path spanning every package, file, and function in the chain, identifying
  which package each step belongs to in addition to Phase 3's existing per-step file and function
  identification.
- **FR-013**: Re-analyzing a workspace in which no involved package's source changed, and none of
  whose imported functions' summaries changed, MUST reuse previously computed results rather than
  recomputing them from scratch, consistent with and extending Phase 2/3's existing incremental
  re-analysis across the package boundary.
- **FR-014**: Scanning a single workspace package alone, without its siblings included in the same
  invocation, MUST produce output identical to Phase 3's existing behavior for that same package
  scanned as an ordinary directory tree — this feature must not change output for any scan that
  doesn't actually span multiple packages.

### Key Entities

- **Workspace**: The set of installable Python package roots the user specifies together in one
  scan invocation — the entities this feature's cross-package resolution operates over, extending
  Phase 3's "current scan's own input files" scope from individual files to whole packages.
- **Package Root**: The base directory of one installable package within the workspace, used to
  resolve that package's own absolute and namespace-relative imports — the package-level analog of
  Phase 3's per-scan common ancestor directory (`compute_scan_root`).
- **Naming Environment (extended)**: Phase 3's per-scan mapping from an imported name to the
  function it refers to (`005-cross-file-interprocedural-taint`'s Naming Environment), now also
  resolving across Package Roots and through a package's own `__init__.py` re-export chain, not
  only among files sharing one directory tree.
- **Cross-Package Call Site**: The point in one workspace package where a function defined in
  another workspace package is invoked — the package-crossing analog of Phase 3's Cross-File Call
  Site, resolved through the extended Naming Environment.
- **Coverage-Gap Finding**: Unchanged in kind from Phase 2/3 — its scope now also covers
  cross-package call chains that cannot be completed within complexity bounds, not only same-file
  or same-directory ones.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: On an evaluation corpus of paired vulnerable/safe multi-package workspace samples —
  including at least one sample exercising an `__init__.py` re-export and one exercising a
  namespace-package relative import — the scanner reports a finding for every vulnerable sample
  where the source and sink are split across a workspace package boundary.
- **SC-002**: On that same corpus, the scanner reports zero findings for safe samples where a
  cross-package function fully sanitizes the data before it would otherwise reach a dangerous
  operation — matching Phase 2/3's zero-false-positive discipline on validated code, now extended
  across a package boundary.
- **SC-003**: A security engineer reviewing a cross-package finding can identify the complete
  source-to-sink path — including which package, file, and function each step belongs to — by
  reading the report alone, without opening the packages to manually trace the imports.
- **SC-004**: Re-scanning a workspace with no source changes since the prior run does not require
  redoing the analysis work already completed on that run — scan cost tracks the size of what
  changed, not the size of the whole workspace.
- **SC-005**: When any function's cross-package analysis cannot be completed within the scanner's
  complexity bounds, the engineer sees an explicit indication of which function was affected,
  distinguishable from both a vulnerability finding and a clean result.
- **SC-006**: Scanning a single workspace package on its own, without its siblings, produces output
  identical to what Phase 3 already produces for that same package scanned alone.

## Assumptions

- "Workspace" means the set of package roots the user explicitly specifies together in one scan
  invocation. The exact mechanics of how a user specifies multiple package roots to the CLI
  (separate arguments, a single workspace root the scanner walks looking for installable-package
  markers, or another mechanism), and how a package root's own layout (flat vs. `src/`) is
  detected, are implementation decisions for planning, not fixed by this spec — mirroring Phase
  3's own precedent of leaving exact resolution-algorithm mechanics to planning, with only the
  requirement that resolution is confident-or-unresolved, never guessed (FR-006), fixed here.
- This feature does not resolve imports into third-party or installed dependencies (site-packages,
  virtual environments) — a deliberate, settled scope boundary (see Input above), not an
  oversight. An import into anything outside the specified workspace is handled exactly like
  Phase 3's existing unresolved-import default (FR-010).
- This feature composes Phase 2's existing per-function `FunctionSummary` mechanism and Phase 3's
  Naming Environment across package boundaries; it does not change how a single function's own
  body is analyzed, only how far a summary's composition and an import's resolution can reach.
- This feature targets the same language frontend and the same set of CWE rule classes Phase 1-3
  already established (`001-single-function-taint`, `004-intrafile-function-summaries`,
  `005-cross-file-interprocedural-taint`); no new source language or rule class is added.
- The `bsommers/synth` corpus has no multi-package workspace fixtures — following Phase 3's own
  verified precedent that it has no multi-file fixtures either — so SC-001/SC-002's evaluation
  corpus requires new, purpose-built multi-package samples. The held-out evaluation harness
  (`006-evaluation-harness`) is a separate, already-shipped concern this feature does not itself
  extend, though its methodology (a held-out, never-tuned-against dataset per constitution
  Principle IV) remains the standard this phase's own detection logic should eventually be
  measured against.
- Complexity-bound behavior (FR-009) and its specific numeric bound are an extension of Phase 2/3's
  existing, already-justified defensive safety valve, not a new concept requiring its own
  independent design decision.

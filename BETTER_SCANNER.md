# Design Brief: A Better Code Scanner

**Status**: Pre-spec research and vision, not a Spec Kit feature spec. This document exists to be
refined via `/speckit-constitution` and `/speckit-specify` in *this* repository (see
[Relationship to the synth repo](#9-relationship-to-the-synth-repo)) — it deliberately does not
use the `FR-###`/`SC-###` format those commands produce.

Originally drafted in [bsommers/synth](https://github.com/bsommers/synth) (the benchmark corpus
and evaluation harness that motivated it) and split into this dedicated repository once the
decision was made to keep the tool being benchmarked independent from the benchmark itself.

## 1. Motivation — what we learned from Synth

[`docs/SCANNER_COMPARISON.md`](https://github.com/bsommers/synth/blob/master/docs/SCANNER_COMPARISON.md)
in the synth repo pointed three real, freshly-installed scanners (Semgrep, Bandit, gosec) at its
synthetic vulnerability corpus and measured them against a known-correct answer key. The numbers
(3-19% recall across the board) aren't a knock on those specific tools — they're a symptom of what
pattern/syntax-based static analysis structurally cannot do, and they point directly at what a
better scanner needs to be:

1. **Business-logic blindness.** None of the three scanners could catch Missing Authorization
   (CWE-862), Incorrect Authorization (CWE-863), CSRF (CWE-352), or Improper Privilege Management
   (CWE-269) — because "this function is missing a permission check" requires understanding
   *intent*, not recognizing a risky-looking API call. A rule-matching engine has nothing to
   pattern-match against for an absence.
2. **Syntactic false positives on already-validated code.** gosec's `G204`/`G304`/`G107` fired on
   negative (safe) samples that differ from their vulnerable counterparts only by *added
   validation* — a fixed argument list instead of a shell string, a canonicalized-and-checked
   path instead of a raw one. The rule can see the risky-looking API call; it cannot see that a
   check earlier in the function already neutralized it.
3. **Taxonomy fragmentation.** None of the three scanners used the corpus's gold files' `CWE-###`
   convention as their native `ruleId` — each required an explicit, tool-specific remapping step
   before their output could even be scored (see
   [SCANNER_COMPARISON.md's remapping section](https://github.com/bsommers/synth/blob/master/docs/SCANNER_COMPARISON.md#required-step-explicit-rule-id--cwe-remapping)).
4. **Build/directory-model brittleness.** `gosec` returned zero results on the Go corpus at first
   because it assumes one Go package per directory — an assumption about project layout, not
   about the code's actual security properties.

The literature backs this up as a general pattern, not an artifact of that one corpus: a
systematic review found that "the high performance of SAST tools in standard benchmarks may be
largely attributed to the overfitting of rules to specific, known vulnerability patterns"
([ScienceDirect](https://www.sciencedirect.com/science/article/pii/S0950584926002028)), and that
simplified benchmarks like OWASP Benchmark "do not accurately reflect the complexity of
real-world development environments — where code is often incomplete, critical business logic
may be obscured, and projects frequently involve multiple programming languages"
([arXiv:2503.09433](https://arxiv.org/html/2503.09433v1)).

## 2. Explicit anti-overfitting stance

**The failure mode to avoid**: writing detection rules keyed to the synth corpus's exact 57
classes, directory layout, or variable names, then declaring victory when it passes. That would
produce a scanner that's good at one corpus and tells us nothing about real-world capability —
exactly the CASTLE benchmark's own caveat, that "tool vendors could theoretically fine-tune their
analyzers to excel on known benchmarks, inflating reported accuracy while not generalizing to
unseen software" ([arXiv:2503.09433](https://arxiv.org/html/2503.09433v1)).

This is also *why this scanner lives in its own repository, separate from synth*: a benchmark
loses credibility if the tool being benchmarked against it can see and be tuned against its exact
answer key from inside the same codebase. Guardrails for whatever spec eventually comes out of
this document:

- **The synth corpus is a smoke test, not a design target.** Passing its self-consistency check
  proves the scanner's plumbing works; it proves nothing about real recall or precision. It
  should be one CI gate among several, never the metric a detection-logic PR is justified by.
- **Primary validation must use held-out, independently-sourced data** the detection logic was
  never tuned against — see [Section 6](#6-evaluation-methodology).
  **Real-world label quality varies enormously between commonly-cited datasets** — CVEfixes has
  high-quality CVE-derived labels across 564 projects, while BigVul, despite being widely used,
  "has very low label accuracy, only 25%"
  ([arXiv:2508.16625](https://arxiv.org/html/2508.16625v2)) — so dataset choice itself is a
  design decision, not an afterthought.
- **Freeze a subset even of the synth corpus** as "never consulted while designing detection
  logic," so at least one check against it isn't circular either.
- **Any new sanitizer-recognition or summary heuristic gets justified by cited real-world
  behavior, not by "does it make the corpus pass."**

## 3. Goals

- Meaningfully higher recall on interprocedural and business-logic-adjacent vulnerability classes
  than pattern-only tools, without collapsing precision to get there.
- Native CWE taxonomy alignment — `ruleId` is a CWE ID from the start, no external remap step
  (directly fixes the friction documented in
  [SCANNER_COMPARISON.md](https://github.com/bsommers/synth/blob/master/docs/SCANNER_COMPARISON.md#required-step-explicit-rule-id--cwe-remapping)).
- Explainable, path-visible findings — a human can see *why* a finding fired (source → sink
  trace), not just that it fired.
- Incremental and scalable enough to run in CI on a changed file set, not a full-repo recompute
  every time.
- **Ultimate capability: cross-module taint tracking** — a vulnerability whose source and sink
  live in different files, packages, or modules should be findable, not just same-function bugs.
- Native SARIF v2.1.0 output, directly compatible with synth's existing
  [`tools/evaluate_scanner.py`](https://github.com/bsommers/synth/blob/master/tools/evaluate_scanner.py)
  and every other SARIF-consuming tool.

## 4. Non-goals (initially)

- Not a fuzzer or DAST — static only, at least through the phases described here.
- Not a claim to fully "solve" business-logic vulnerability classes — the goal is meaningfully
  better recall and better explainability on them, with human review still expected, not
  automation replacing it.
- Not committing to full whole-program points-to analysis precision from day one — see the
  scalability discussion in [Section 5.3](#53-interprocedural-analysis-via-function-summaries-compositional-not-whole-program).
- Not multi-language-in-one-pass initially. Cross-file, same-language analysis comes before
  cross-language/cross-service analysis — see [Section 5.7](#57-roadmap-phases).
- Not a source of MITRE ATT&CK technique detection. ATT&CK describes adversary behavior at
  runtime, not weaknesses in source code, and most of its catalog has no code-level manifestation
  a static scanner could ever see, regardless of analysis depth. A bounded, honest adjacent
  capability — annotating findings with their published CAPEC/ATT&CK cross-references, never
  claiming to detect a technique directly — is tracked as a separate, unscheduled feature:
  `specs/002-capec-attack-annotation`. Runtime/behavioral ATT&CK detection itself is tracked as an
  explicitly out-of-scope, separate future tool in `FUTURE_TOOLS.md`.

## 5. Architecture proposal

### 5.1 Core representation: a per-file semantic IR

Rather than matching on raw text or a bare AST, each language frontend parses to a common
intermediate representation combining an AST, control-flow graph, and lightweight data-flow
edges — the Code Property Graph model Joern pioneered, which "unif[ies] ASTs, CFGs, and DFGs" as
"a generic container format" so the same downstream analysis and query logic works across
language frontends ([docs.joern.io](https://docs.joern.io/code-property-graph/)). This project
doesn't need Joern's exact implementation, but the representational idea — one graph, multiple
analysis layers, language-agnostic downstream tooling — is the right foundation.

### 5.2 Detection model: sources, propagators, sanitizers, sinks

This is the direct fix for false-positive class #2 in [Section 1](#1-motivation--what-we-learned-from-synth).
Instead of "does this line match a risky-API-call pattern," Semgrep's taint model separates rules
into **sources** (user-controlled input), **propagators** (patterns that carry taint forward),
**sanitizers** (patterns that mark data as safe), and **sinks** (dangerous locations flagged only
if *tainted* data reaches them)
([semgrep.dev/docs](https://semgrep.dev/docs/semgrep-code/semgrep-pro-engine-data-flow)). Under
this model, `cwe-078`'s negative sample in synth (`exec.Command("ping", "-c", "1", host)`, fixed
argument list) simply never becomes tainted the way the vulnerable variant's shell-string
concatenation does — the sanitizer/propagator distinction is exactly the missing piece `G204`'s
bare syntactic match lacks.

### 5.3 Interprocedural analysis via function summaries (compositional, not whole-program)

Cross-function analysis is where recall on real bugs actually comes from, but whole-program
points-to analysis has a hard precision/scalability tradeoff: context-insensitive analysis scales
but loses precision, while context- and flow-sensitive analysis is more precise but "significantly
increases the number of constraints in the constraint graph and reduces scalability" (per the
points-to analysis literature surveyed for this document). Facebook's Infer sidesteps this with
**bi-abduction**: each function is analyzed *independently of its callers*, producing a summary
(a pre/post specification — given tainted parameter X, does it reach an internal sink? does it
return tainted data?) that is then composed at call sites. This "enables Infer to scale to large
codebases and run quickly on code-changes in an incremental fashion, while still performing an
inter-procedural analysis that reasons across procedure boundaries"
([github.com/facebook/infer](https://github.com/facebook/infer/blob/main/infer/src/labs/README.md)).
A summary-based approach is the proposed foundation here for the same reasons: it scales, it's
incremental (only re-summarize changed functions), and — critically for
[Section 5.4](#54-cross-filecross-module-linking-a-naming-environment) — a summary is a natural
unit to pass across a file or module boundary without needing a monolithic whole-program pass.

### 5.4 Cross-file/cross-module linking: a naming environment

Semgrep's interfile analysis works by first building "a naming environment: a mapping that tells
us the function `foo` called in file1 is the same `foo` defined in file2," then running its
dataflow algorithm "using the naming environment to follow data flow across file boundaries"
([semgrep.dev/docs](https://semgrep.dev/docs/semgrep-code/semgrep-pro-engine-intro)). Combined
with function summaries from 5.3, this is the mechanism proposed for cross-module reach: extend
the naming environment's resolution beyond same-package imports to cross-package, cross-JAR,
cross-Go-module, and cross-Python-package imports, treating third-party/stdlib functions not
analyzed in-house as small hand-authored or crowd-sourced "boundary summaries" (a known sanitizer,
a known sink, or opaque/pass-through) rather than attempting to analyze every dependency's source.

### 5.5 Native taxonomy alignment

Every summary and rule is tagged with a CWE ID as its `ruleId` from the start — not a
scanner-specific code translated later. This is a direct, low-risk fix for the remapping tax every
scanner in [SCANNER_COMPARISON.md](https://github.com/bsommers/synth/blob/master/docs/SCANNER_COMPARISON.md)
imposed.

### 5.6 Output: SARIF v2.1.0 with populated `codeFlows`

Findings should carry their full source→sink path in SARIF's `codeFlows`/`threadFlows`
structures, not just an endpoint location. This is also a direct continuation of synth's own
unfinished business: the external reference material synth's constitution and initial spec were
drafted from proposed exactly this — "diff the `codeFlows` objects embedded within the SARIF
results... to assign partial credit if the scanner successfully flags the execution sink but
fails to trace the path back up to the untrusted... source" — and synth's
[research.md #5](https://github.com/bsommers/synth/blob/master/specs/001-java-go-python-corpus/research.md)
explicitly deferred inter-procedural taint-flow scoring as future work. A scanner that populates
real `codeFlows` is what makes that partial-credit evaluation possible at all.

### 5.7 Roadmap phases

Each phase should be independently shippable and evaluated (per [Section 6](#6-evaluation-methodology))
before the next begins — mirroring synth's own constitution-driven "complete one increment before
starting the next" discipline.

| Phase | Scope | What it fixes |
|---|---|---|
| 0 | Baseline pattern parity with existing OSS scanners | Sanity floor — not itself the goal |
| 1 | Single-function semantic taint (source/sanitizer/sink within one function) | The `G204`-style false-positive class |
| 2 | Intra-file interprocedural via function summaries | Helper-function indirection within one file |
| 3 | Cross-file, same-package/module interprocedural | Naming environment resolves calls across files |
| 4 | **Cross-module** (cross-package, cross-JAR, cross-Go-module, cross-Python-package), same language | The stated ultimate goal of this document |
| 5 (stretch) | Cross-service / cross-language boundary tracking via explicit API-boundary contracts (an HTTP handler's parameter flowing into a gRPC client call to another service, in another language) | The "polyglot microservice" scenario synth's own originating design note called out and deferred |

## 6. Evaluation methodology

- **The synth corpus**: an early smoke test only, consumed as an external dependency (clone or
  pin a commit of `bsommers/synth`), never vendored or copied in. Required to pass; not
  sufficient evidence of real-world capability (see [Section 2](#2-explicit-anti-overfitting-stance)).
- **Primary evaluation**: a held-out, real-world CVE-derived dataset never consulted while
  designing detection logic. CVEfixes is the preferred starting point for label quality; DiverseVul
  and PrimeVul are reasonable supplements. BigVul should be treated with caution given its
  documented ~25% label-accuracy problem
  ([arXiv:2508.16625](https://arxiv.org/html/2508.16625v2)) rather than used as a primary source
  of truth.
- **Metrics tracked per phase**, not just at the end: precision/recall/F1 on the held-out set,
  false-positive rate specifically on validated/safe code (synth's own SC-006 discipline, applied
  to the held-out set too), and wall-clock/memory scaling as input size grows — a regression in
  the last one is itself a finding, not just a performance nit.
- **No rule or summary heuristic gets added or tuned by looking at held-out answers.** If a
  held-out false negative motivates a new sanitizer pattern, that pattern must be justified by
  independently-documented real-world behavior (a CWE description, a framework's own security
  docs), not reverse-engineered from the missed case.

## 7. Where LLMs might fit (optional, hybrid — not the core engine)

Recent work on combining LLMs with static analysis is directly relevant and worth tracking, but
should stay in a bounded, non-load-bearing role — an LLM-driven reachability decision would break
the deterministic, reproducible scoring this whole effort depends on (see synth's own
[Principle II](https://github.com/bsommers/synth/blob/master/.specify/memory/constitution.md#ii-deterministic-reproducible-comparison),
which this project should adopt an equivalent of in its own constitution). IRIS is described as
"the first neuro-symbolic approach for vulnerability detection that combines the strengths of
static analysis and LLMs without suffering their limitations," and combined SAST+LLM approaches
have shown F1 improvements of "17-60%" over either alone in recent SQL injection detection
benchmarks. Proposed narrow roles, not a replacement for Sections 5.2-5.4's symbolic engine:

- Triaging and explaining findings the symbolic engine already produced (turning a raw taint path
  into a human-readable explanation).
- Suggesting *candidate* sanitizer or business-rule patterns for human review and explicit
  addition to the rule set — never auto-applied, and always subject to the same held-out
  validation as any other detection-logic change.

The core source-to-sink reachability decision stays deterministic and symbolic.

A concrete future instantiation of this hybrid role — drafting a reviewable remediation patch for
a finding, scoped to an isolated code-flow sub-graph, then re-verified by the deterministic
scanner rather than trusted on the LLM's word — is tracked as a backlog feature:
`specs/003-ai-remediation-coordinator`.

## 8. Open questions / risks

- Where's the actual precision/scalability knee for compositional (bi-abduction-style) summaries
  vs. a heavier context-sensitive points-to analysis, for this project's target languages? This
  needs empirical measurement, not an assumption.
- How do we bound analysis time on a large monorepo without an ad hoc "give up" heuristic that
  becomes its own blind spot (a function skipped for being "too complex" is a silent false
  negative)?
- What's the concrete contract format for Phase 5's cross-service boundary tracking — OpenAPI
  specs, protobuf definitions, something bespoke? This is unresolved and should be its own
  research spike before Phase 5 is scoped in detail.
- Should sanitizer/source/sink pattern authorship be purely hand-curated, or partially
  learned/suggested (see Section 7)? Any learned component reintroduces the overfitting risk
  Section 2 exists to guard against, and needs its own explicit guardrail if adopted.
- Does "one CWE ID per finding" stay adequate once cross-module chains are involved, or do
  multi-hop findings need a compound/chain identifier? SARIF's `codeFlows` structure may already
  cover this — needs verification against real multi-hop examples once Phase 4 exists.
- Which languages does this project target first? Synth's own corpus covers Java, Go, and Python
  — matching that would let Phase 0-4 be validated against it directly, but the choice should be
  made explicitly in the constitution/spec, not inherited by default.

## 9. Relationship to the synth repo

- [bsommers/synth](https://github.com/bsommers/synth) owns the corpus and the scanner-agnostic
  evaluation harness (`tools/evaluate_scanner.py`, `tools/generate_gold.py`). This repository
  (the scanner itself) is a *consumer* of that harness, not a fork or vendored copy of it —
  changes here never modify synth's corpus or scoring logic.
- [`docs/SCANNER_COMPARISON.md`](https://github.com/bsommers/synth/blob/master/docs/SCANNER_COMPARISON.md)
  in synth is the empirical motivation [Section 1](#1-motivation--what-we-learned-from-synth)
  draws from — reread it alongside this document.
- This document is intentionally **not** a Spec Kit `spec.md` — no `FR-###`/`SC-###` identifiers,
  no user stories. The `.specify/` and `.claude/skills/` scaffolding in this repo is ready for
  `/speckit-constitution` (to establish this project's own governing principles — deterministic
  scoring, held-out evaluation discipline, etc., informed by but distinct from synth's) followed
  by `/speckit-specify`, using this document (plus its cited sources) as the seed input.

## References

- [Cross-file analysis | Semgrep](https://semgrep.dev/docs/semgrep-code/semgrep-pro-engine-intro)
- [Cross-file analysis taint traces | Semgrep](https://semgrep.dev/docs/semgrep-code/semgrep-pro-engine-data-flow)
- [About data flow analysis - CodeQL](https://codeql.github.com/docs/writing-codeql-queries/about-data-flow-analysis/)
- [Code Property Graph | Joern Documentation](https://docs.joern.io/code-property-graph/)
- [Infer: labs/README.md - facebook/infer](https://github.com/facebook/infer/blob/main/infer/src/labs/README.md)
- [Compositional shape analysis by means of bi-abduction (POPL '09)](http://www0.cs.ucl.ac.uk/staff/p.ohearn/papers/popl09.pdf)
- [Leveraging LLMs for advanced static code analysis (ScienceDirect)](https://www.sciencedirect.com/science/article/pii/S0950584926002028)
- [CASTLE: Benchmarking Dataset for Static Code Analyzers and LLMs (arXiv:2503.09433)](https://arxiv.org/html/2503.09433v1)
- [Data and Context Matter: Towards Generalizing AI-based Software Vulnerability Detection (arXiv:2508.16625)](https://arxiv.org/html/2508.16625v2)
- [IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities (arXiv:2405.17238)](https://arxiv.org/abs/2405.17238)
- [Friends or Foes? Combining Static Analysis Tools and LLMs for Vulnerability Detection (ICST 2026)](https://conf.researchr.org/details/icst-2026/iteqs-2026-papers/1/Friends-or-Foes-Combining-Static-Analysis-Tools-and-LLMs-for-Vulnerability-Detection)

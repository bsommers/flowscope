# Future Tools (Out of Scope for taintscope)

Placeholder tracking doc for tool ideas that are adjacent to taintscope but explicitly out of its
scope (constitution non-goal: static analysis only, not a fuzzer or DAST) — kept here so they
aren't lost, without pulling their implementation into this repository. This mirrors the
separation this repo already keeps between itself and
[`bsommers/synth`](https://github.com/bsommers/synth) (README "Relationship to synth",
BETTER_SCANNER.md §2/§9): a tool with a genuinely different scope gets tracked and, eventually,
built in its own place — not folded into taintscope's codebase or roadmap.

---

## 1. Runtime/behavioral ATT&CK technique detection

**Status**: Idea only. Not started, not spec'd, no repository exists yet. Working name: TBD.

**What it would be**: a tool that observes actual running-system or network behavior (process
execution, network calls, file/registry activity, telemetry/log correlation, etc.) to detect
adversary techniques from the MITRE ATT&CK catalog directly — something closer to an EDR or
SIEM-correlation tool than a source-code scanner.

**Why it's not part of taintscope**: ATT&CK describes what an adversary *does at runtime*, not a
weakness *in source code*. Most of its ~200 techniques (lateral movement, command and control,
persistence, defense evasion, exfiltration, etc.) have no source-code-level manifestation at all —
no amount of taint-tracking depth (including taintscope's eventual cross-module Phase 4) makes
them visible to a static scanner. Building this into taintscope would violate the constitution's
static-analysis-only non-goal and mix two fundamentally different engineering problems
(a symbolic IR/taint model vs. event-stream ingestion and correlation) into one codebase.

**Relationship to taintscope**: complementary, not competing. taintscope, together with its
tracked-but-unscheduled `specs/002-capec-attack-annotation` feature, can tell you "this code
weakness could enable ATT&CK technique T1059." This future tool would tell you "technique T1059
was actually observed happening." Together they'd cover the "could happen" (static) and
"did happen" (runtime) halves of the same MITRE-taxonomy story — two tools, two repos, one shared
vocabulary.

**Next steps when this gets picked up**: start with its own design brief in its own repository,
with its own constitution — the way `BETTER_SCANNER.md` and this repo's constitution were the
starting point for taintscope itself. Do not add runtime/behavioral detection code here.

---

*Add more candidate future tools above this line as they come up.*

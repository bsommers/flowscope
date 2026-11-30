# Next-Milestone Input Plan (post v0.4.6)

Date: 2026-11-16. Consolidates three parallel research passes (roadmap status, vulnerability-finding
improvements by a Fable 5.2 agent, LAVA applicability). **Findings are agent-reported and not yet
independently verified**; the Clarify and Research sections say what to confirm first.

## 1. Context

- v0.4.6 shipped; no active milestone. `.planning/ROADMAP.md` is stale (stops at v0.4.3).
- Existing backlog (`docs/BACKLOG.md`): synth corpus Phase 2 (five framework mirrors to n>=39 vuln/safe),
  Phase 3 (per-CWE strata, 9 CWEs x py/js/ts/go), `SYNTH_TOKEN` secret for `bench.yml`, uncommitted
  `.planning/STATE.md` / `CHECKPOINT.md` edits.
- Re-scored synth corpus (v0.4.6 binary, ruleId+uri, +-3 lines):

| Lang | P | R | Recall on 9 taint CWEs |
|---|---|---|---|
| Python | 69.8% | 60.0% | 29/34 |
| Go | 48.4% | 26.3% | 14/34 |
| JS | 65.6% | 42.0% | 19/34 |
| TS | 62.5% | 40.0% | 20/34 |

- Docs overstate: README badge 87.9% precision, BENCHMARK_REPORT 76.9%. The "held-out" PrimeVul/DiverseVul
  samples are 720 synthetic Python functions, so the "100%" in CHECKPOINT.md is meaningless.

## 2. Strategic conclusion

Frontend coverage gaps, not the taint engine, are the main cap on detection. Fix frontends and measurement
before expanding the synth corpus (existing Phases 2-3) or adding languages. Do not pursue LAVA. Defer new
languages.

## 3. Proposed milestone scope (ordered)

| # | Work | Effort | Notes |
|---|---|---|---|
| 0 | Honest baseline: fix stale README/BENCHMARK numbers, relabel fake "held-out" data, refresh ROADMAP.md, resolve STATE/CHECKPOINT edits | 1-2 d | Prereq for everything | <!-- claims-guard: allow -->
| 1 | Stop frontends silently dropping taint: unknown expr = union of child taint; unknown stmt recurses into nested blocks; lower `elif`, `while`, `+=`, join, closures/lambdas, match/switch, append; JS try/await/for-of/ternary. Keep 60 handler probes as CI gate (Python 9/24, JS 7/20, Go 9/16 detected today) | 2-3 w | Largest real-world recall gain. Risk: FP and latency rise |
| 2 | Real-world ground truth: repo-level CVE vuln/fixed commit pairs (CVEfixes, OSSF CVE benchmark, PatchEval); file+CWE and flow-step matching (fixes gold-line vs sink-line double counting, CWE-434 mislabelled 022) | 1-2 w, parallel with 1 | Expect unflattering numbers |
| 3 | Rule-pack parity for Go/JS/TS: add CWE-020/434/502/918 (and Go 094) YAML | days | Go recall ~26% -> ~50% est. |
| 4 | Replace corpus-fitted source/sink models: real framework sources, receiver-typed sinks, fix `.write()`=XSS and `self.<field>` source bugs, `sinks.rs:479` underscore-private heuristic, thin sanitizer sets (Go 3, JS 6); optional LLM-mined library specs (IRIS-style) | 3-4 w | Synth recall may drop where fixtures use bare-param sources |
| 5 | Opt-in LLM layer: authorization CWEs (862/863/306/287/269/352/276 = 14 of 50 Python gold, 0 detected) and FP triage, reusing `src/remediation/provider/*` | 2-3 w | Must stay behind flag, cached verdicts, local Ollama option, to keep determinism/zero-telemetry |
| 6 | Existing synth Phases 2-3 | per existing plan | Re-scope after 1-2: corpus never exercises the constructs in item 1 |
| 7 | `SYNTH_TOKEN` secret on both repos | minutes | Ops |

Suggested phasing: M-A = items 0, 1, 2, 3, 7. M-B = items 4, 6. M-C = item 5, then Java.

## 4. Languages

- Add none now: each frontend is 1,100-1,900 lines of bespoke lowering and would inherit item 1's gaps.
- After items 1-4: Java first (best ground truth: OWASP Benchmark, CWE-Bench-Java, Juliet; synth `java`,
  `java-spring` exist), then PHP, then C#.
- Not C/C++, Rust, Zig, Solidity, asm: memory-safety classes need pointer/bounds/range analysis the
  name-flattened taint-summary IR cannot express.

## 5. LAVA decision

Do not adopt. Reasons: no C frontend (tree-sitter grammars are py/js/ts/go/proto only), LAVA bugs are
mostly CWE-125/787 vs flowscope's web CWEs, synthetic-bug realism concerns, heavy toolchain (PANDA,
Postgres, Ubuntu 22.04 Docker), DB-bound ground truth unfit for CI. Revisit only if a C frontend becomes a
goal; then prefer Juliet/SARD and the existing synth `corpus/c`. Unchecked: LAVA license and last-commit date.

## 6. Handoff to milestone planning

**Specification (spec-phase):** acceptance gates per item: probe suite pass rate (target set by the
milestone, baseline 25/60); scored P/R per language on both synth and real-CVE sets; no regression in
determinism; matching rule (file+CWE, flow-step) defined once and shared by eval and `src/report/compare.rs`.

**Clarification (discuss-phase) questions for the owner:**
1. Accept lower headline numbers after re-baselining? Is README badge to be auto-generated from eval output?
2. Is the LLM layer acceptable at all given the zero-telemetry promise; opt-in only?
3. Priority: real-world recall (items 1, 4) vs corpus statistical power (item 6)?
4. Java as the next language, or is another ecosystem more important?

**Research (phase-researcher):** verify the agent's probe and rescoring results by reproducing them
(scratch files: `/tmp/claude-1000/-home-bill-src-flowscope/c2b607cb-4f8f-46f4-87ab-e4adfed5e492/scratchpad`,
may be cleared; copy anything kept); confirm cited code locations (`src/ir/parser.rs:903-936`,
`src/engine/propagate/expr.rs:344`, `stmt.rs:223`, `sinks.rs:479`); evaluate CVEfixes / OSSF / PatchEval
licensing and repo-level availability; IRIS-style spec mining cost; LLM FP-triage literature (arXiv
2601.22952, 2601.18844, IRIS 2405.17238, PatchEval 2511.11019).

**Implementation order:** 0 -> (1 || 2) -> 3 -> 7, with the probe suite landed first as the gate for item 1.

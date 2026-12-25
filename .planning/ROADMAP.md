# Roadmap: Flowscope

## Overview

v0.5.0 raises real-world vulnerability recall and makes every published number honest. The work starts by correcting the stale benchmark claims and landing the 60-probe suite as a CI gate (Phase 5). Two independent tracks then run in parallel: the Python/JS/TS/Go frontends stop silently dropping taint (Phase 6), and a repo-level real-CVE benchmark with a single shared matching rule replaces synthetic-only evidence (Phase 7). With a trustworthy gate and scorer in place, Go/JS/TS rule-pack parity (Phase 8), the framework-aware source/sink model rework (Phase 9), and the re-scoped synth corpus expansion (Phase 10) follow. The opt-in, cached, local-capable LLM layer comes last, split into its substrate (Phase 11) and its semantic detectors plus false-positive triage (Phase 12). Lower headline numbers after re-baselining are an accepted outcome, not a failure.

Phase numbering continues from v0.4.3 (Phases 1-4). v0.4.4-v0.4.6 shipped as point releases without numbered phases (`.planning/milestones/v0.4.6-phases/` is empty), so v0.5.0 starts at Phase 5.

## Milestones

- ✅ **v0.4.3 Architecture Remediation & Hardening** — Phases 1–4 (shipped 2026-10-17)
- ✅ **v0.4.4–v0.4.6 Post-Release Hardening, Distribution & Benchmark Power** — point releases, no numbered phases (shipped 2026-10-22 to 2026-11-02)
- ✅ **v0.5.0 Frontend Taint Fidelity, Real-World Ground Truth & Opt-in LLM Triage** — Phases 5–12 (shipped 2026-12-25)
- 🚧 **v0.6.0 Language Expansion (`LANG-01` Java Frontend)** — Phase 13+ (in progress)

## Phases

<details>
<summary>✅ v0.4.3 Architecture Remediation & Hardening (Phases 1–4) — SHIPPED 2026-10-17</summary>

- [x] **Phase 1: Critical Architectural & Correctness Fixes (P0)** (3/3 plans) — completed 2026-10-16
- [x] **Phase 2: High-Impact Engine Modular Refactoring (P1)** (2/2 plans) — completed 2026-10-16
- [x] **Phase 3: Maintainability, DRY Consolidation & Sandbox Hardening (P2)** (2/2 plans) — completed 2026-10-16
- [x] **Phase 4: Polyglot Extensibility & Standalone Packaging (P3)** (2/2 plans) — completed 2026-10-17

</details>

<details>
<summary>✅ v0.4.4–v0.4.6 Post-Release Hardening, Distribution & Benchmark Power — SHIPPED 2026-10-22 to 2026-11-02</summary>

Point releases delivered outside the numbered-phase workflow (no phase directories; history lives in `CHANGELOG.md`, `docs/BACKLOG.md`, and git tags).

- [x] **v0.4.4** (2026-10-22): resolved the 15 post-release code-review findings and 4 unused `WorldIndex` fields, established the `cargo-llvm-cov` coverage baseline (88.74% lines / 85.48% functions), fixed multi-patch line-drift, stale-line guard, and CRLF preservation in `flowscope fix --apply`, and merged PR #14 (MCC in `eval/`) and PR #16 (self-contained corpus fixtures).
- [x] **v0.4.5** (2026-10-27): cross-platform installers and multi-target binary distribution.
- [x] **v0.4.6** (2026-11-02): backlog #12 (held-out benchmark slices expanded to n >= 39), #13 (CI corpus syntax validation gate), #15 (`flowscope-eval power` / stability subcommands), end-to-end MCC reporting, synth corpus Phase 1 power expansion, official branding assets.

</details>

**Phase Numbering:**
- Integer phases (5, 6, 7, ...): Planned v0.5.0 milestone work
- Decimal phases (e.g. 6.1): Urgent insertions (marked INSERTED)

**v0.5.0 phases (sequential IDs, continuing from Phase 4):**

- [x] **Phase 5: Honest Baseline, Probe Gate & CI Ops** - Re-derivable benchmark numbers, corrected claims, 60-probe CI gate, `bench.yml` green on both repos with `SYNTH_TOKEN`
- [x] **Phase 6: Frontend Taint Fidelity** - Probe gate is Python 24/24, JavaScript 20/20, Go 16/16 (`60/60`). Latency optimized 2.1×–7.0× (`interprocedural` 7.47 ms, 60-probe suite 17.63 ms — both `<25 ms`; 242–331-file `synth@3e4e66f` corpora 54.5–200.1 ms).
- [x] **Phase 7: Real-World CVE Ground Truth** - 24 pinned CVE files scored (6 per language; `sample_size_too_small_for_headline: false`; pooled precision 0.0465, recall 0.0833, MCC −0.7879).
- [x] **Phase 8: Go/JS/TS Rule-Pack Parity** - Go and JavaScript/TypeScript rules for CWE-020/434/502/918 (Go also CWE-094), a language × CWE matrix test, and Go taint-CWE recall 27/34 at precision 0.5714
- [x] **Phase 9: Framework-Aware Source/Sink Model** - Framework request sources, receiver-typed sinks, documented visibility, sanitizer fixtures. Synth pooled precision 0.6433 → 0.6923, recall 0.5314 → 0.5217, MCC +0.1392 → +0.2140 (`--source-mode all-params`)
- [x] **Phase 10: Synth Corpus Expansion (Re-scoped)** - Five framework mirrors at 39/39 and the vuln_01..08 / safe_01..08 matrix on python, javascript, typescript, and go. Pinned at `bsommers/synth@3e4e66f`
- [x] **Phase 11: Opt-in LLM Substrate & Spec Mining** - `flowscope llm` is opt-in. Verdicts are cached. Ollama is the default local provider. Mined YAML stays unloaded until the unreviewed marker is removed
- [x] **Phase 12: LLM Semantic Detectors & FP Triage** - `flowscope llm detect` and annotate-only `flowscope llm triage`. Python auth gold `9/14` (`0.6429`). Real-CVE n=6 triage precision `+0.0151`, recall loss `0.0000`. Scan SARIF is unchanged when the layer is off

## Phase Details

### Phase 5: Honest Baseline, Probe Gate & CI Ops
**Goal**: Every published precision/recall number is re-derivable from committed scripts, the 60-probe suite protects frontend work as a CI gate, and planning/docs artifacts tell the truth about v0.4.4–v0.4.6 and v0.5.0.
**Depends on**: Nothing (first phase of v0.5.0; v0.4.6 is shipped)
**Requirements**: BASE-01, BASE-02, BASE-03, BASE-04, FRONT-01, OPS-01
**Success Criteria** (what must be TRUE):
  1. Running the badge script against current eval output (including negative controls) produces the README precision badge value, and every figure in `docs/BENCHMARK_REPORT.md` matches that same eval output with no hand-written numbers.
  2. `eval/data/sample_primevul.jsonl` and `sample_diversevul.jsonl` are labelled synthetic smoke data (or replaced), and a search for "held-out" and "100% precision-recall" across `.planning/CHECKPOINT.md` and `docs/` finds no unqualified claim.
  3. A fresh clone can run committed scripts to reproduce the per-language synth P/R rescoring and the 60 handler probe results; any divergence from the agent-reported baseline (25/60: Python 9/24, JS 7/20, Go 9/16) is recorded and the reproduced figures become the gate baseline.
  4. A CI job runs the 60 probes and fails when the detected count for any language drops below baseline, and passes at baseline.
  5. `bench.yml` on both GitHub repos clones synth using `SYNTH_TOKEN` and completes, and `ROADMAP.md`, `STATE.md`, `CHECKPOINT.md`, and `docs/BACKLOG.md` agree on v0.4.4–v0.4.6 shipped and v0.5.0 in progress.
**Plans:** 8 plans

Plans:
- [x] 05-01-PLAN.md — Probe gate tracer: Rust gate test + ratchet baseline + `flowscope-eval probes` (python slice)
- [x] 05-02-PLAN.md — Author the full 60-probe suite (24/20/16) and freeze reproduced baseline counts
- [x] 05-03-PLAN.md — Re-derivable benchmark numbers: `bench-summary` rescoring + `bench-render` generated README/BENCHMARK_REPORT blocks with `--check`
- [x] 05-04-PLAN.md — Claims guard (`check-claims`) and synthetic-smoke labelling of the sample datasets
- [x] 05-05-PLAN.md — Docs truth pass: planning-state sync script, corrected/dated-corrected claims, CHANGELOG entries
- [x] 05-06-PLAN.md — `scripts/reproduce_baseline.sh` and the agent-reported vs reproduced divergence record
- [x] 05-07-PLAN.md — CI: fork-safe `probe-gate` + `docs-honesty` workflow jobs; bench.yml synth skip, dispatch, drift check
- [x] 05-08-PLAN.md — `SYNTH_TOKEN` present on both repos; `bench.yml` green on `bsommers/flowscope` run 46800174497 and `nonontic/flowscope` run 46800298220 (`8b94d8a`)

### Phase 6: Frontend Taint Fidelity
**Goal**: The Python, JS/TS, and Go frontends no longer silently drop taint through common language constructs, so handler-style vulnerabilities are detected end to end.
**Depends on**: Phase 5 (FRONT-01 probe gate must exist). Can run in parallel with Phase 7.
**Requirements**: FRONT-02, FRONT-03, FRONT-04, FRONT-05, FRONT-06
**Success Criteria** (what must be TRUE):
  1. A tainted value passing through an unrecognised expression, or sitting inside the nested block of an unrecognised statement, still reaches its sink and is reported, shown by a regression test in each language.
  2. Python probes with taint flowing through `elif`, `while`, `+=`, `str.join`, `list.append`, lambdas/closures, and `match` each report the source-to-command-sink finding.
  3. JS/TS probes using `try`/`catch`, `await`, `for…of`, ternary, closures/callbacks, and `switch` each report the finding.
  4. Go probes using `switch`/`select`, `func` literals, `range`, and compound assignment each report the finding.
  5. The probe suite detects at least 90% of probes per language (Python >= 22/24, JS >= 18/20, Go >= 15/16 on the current counts), the CI gate baseline is raised to match, and full-scan latency on the benchmark fixtures stays within the sub-25ms budget with precision/recall deltas versus the Phase 5 baseline reported.
**Plans**: implemented on `phase6-frontend-taint`; Phase 8 ratcheted the probe baseline to 60/60; pre-`v0.5.0` engine parallelization & `RuleIndex` optimization reduced latency 2.1×–7.0× (`interprocedural` `7.47 ms`, 60-probe suite `17.63 ms` `< 25 ms`; `tests/fixtures/corpus/` `26.80 ms`; 242–331-file `synth@3e4e66f` corpora `54.5–200.1 ms` with `LATENCY_CEILING_MS = 25.0` unchanged).

### Phase 7: Real-World CVE Ground Truth
**Goal**: Maintainers can score Flowscope against real vulnerable-vs-fixed repository commits using one shared, flow-aware matching rule, and publish honest per-language numbers.
**Depends on**: Phase 5 (reproducible scoring scripts and regenerated baseline). Can run in parallel with Phase 6.
**Requirements**: TRUTH-01, TRUTH-02, TRUTH-03, TRUTH-04, TRUTH-05
**Success Criteria** (what must be TRUE):
  1. A repo-level benchmark of vulnerable/fixed commit pairs for Python, JS/TS, and Go exists, assembled from CVEfixes, the OSSF CVE benchmark, and/or PatchEval, with source, licence, and pinned commit SHAs recorded for every entry.
  2. A finding counts as a hit when any step in its `codeFlows` reaches the gold line, and a test shows the helper-construction-line vs caller-sink-line case is counted once, not twice.
  3. CWE-434 findings at the gold line no longer carry a CWE-022 label, covered by a regression test.
  4. `eval/` and `src/report/compare.rs` call the same matching function, and a test fails if they disagree on identical inputs.
  5. Two eval runs on the pinned commits produce identical per-language precision, recall, and MCC, and those figures are published alongside the synth results.
**Plans**: implemented on `phase7-cve-ground-truth` (shared `--score-flow-aware` matcher); expanded pre-`v0.5.0` from `n=6` to `n=24` pinned, permissively-licensed CVEs (6 Python, 6 Go, 6 JS, 6 TS; `sample_size_too_small_for_headline: false`; pooled precision `0.0465`, recall `0.0833`, MCC `-0.7879`).

### Phase 8: Go/JS/TS Rule-Pack Parity
**Goal**: Go and JS/TS detect the same CWE families as Python, or explicitly declare a family unsupported.
**Depends on**: Phase 5 (FRONT-01 gate must exist). Sequenced after Phases 6 and 7 per the source plan so recall and precision deltas are attributable to the rules.
**Requirements**: RULE-01, RULE-02, RULE-03
**Success Criteria** (what must be TRUE):
  1. Scanning the vulnerable fixtures for CWE-020, CWE-434, CWE-502, and CWE-918 in Go and JS/TS, and CWE-094 in Go, reports a finding with the correct CWE, and the paired safe fixture reports none.
  2. A language x CWE coverage matrix is generated, and a test fails when a CWE supported for Python has neither a rule nor an explicit "unsupported" marker for another language.
  3. Go recall on the synth taint CWEs rises above the 14/34 baseline with precision at or above the re-baselined figure, and both numbers are recorded.
**Plans**: implemented on master. Go taint-CWE recall 13/34 → 27/34. Go precision 0.4667 → 0.5714. JavaScript 0.6333 → 0.65. TypeScript 0.6 → 0.6667. Python unchanged. `make` is reported only when the length is a parameter. Upload writes are reported only when the final path component is tainted. `Parse` is CWE-094 only for `template.New(...).Parse`.

### Phase 9: Framework-Aware Source/Sink Model
**Goal**: Findings come from modelled real framework sources and receiver-typed sinks rather than corpus-fitted rules, with honest before/after numbers.
**Depends on**: Phases 6, 7, and 8 (fidelity fixes, real-CVE scorer, and the new Go/JS rule packs must exist before reworking the models they rely on)
**Requirements**: MODEL-01, MODEL-02, MODEL-03, MODEL-04, MODEL-05
**Success Criteria** (what must be TRUE):
  1. Plain file `f.write(content)` and a bare function parameter are no longer flagged CWE-079, `rules/python/cwe-079.yaml` no longer treats any parameter as a source or any `.write()` as a sink, and real request data rendered unescaped is still flagged.
  2. Taint originating from Flask/Django/FastAPI, Express/Koa, and net/http/gin request objects is reported, while an arbitrary bare parameter is not, with one fixture per framework.
  3. A sink is matched by receiver type where the type is resolvable (a same-named method on a non-matching type is not flagged), and `self.<field>` is no longer reported as a source with no inflow, each covered by a regression test.
  4. Private-function handling in `sinks.rs` follows an explicit, documented visibility rule instead of the underscore-prefix heuristic.
  5. Each added Go and JS sanitizer has a fixture proving it clears taint, and synth and real-CVE numbers before and after the rework are recorded as the new baseline.
**Plans**: implemented. `flowscope scan` and `flowscope fix` default to `--source-mode framework`. `compare --verify-recall`, the probe gate, and the synth bench stay on `all-params`. On `bsommers/synth@9e90d89a` (all-params): pooled precision 0.6433 → 0.6923, recall 0.5314 → 0.5217, F1 0.5820 → 0.5950, MCC +0.1392 → +0.2140 (TP/FP/FN/TN 110/61/97/95 → 108/48/99/108). Python precision 0.6977 → 0.8056, taint-CWE recall 29/34 → 28/34 (CWE-020 3/3 → 2/3). Go precision 0.5714 → 0.6585, taint-CWE recall 27/34 → 26/34 (CWE-502 3/3 → 2/3). JavaScript and TypeScript unchanged. Real-CVE feasibility sample (n=6, still not a headline): pooled TP/FP/FN/TN 2/5/4/5 → 2/10/4/2, precision 0.2857 → 0.1667, recall 0.3333 unchanged, MCC −0.1627 → −0.5000. The two synth misses are propagator gaps unmasked by private-helper suppression (`int(request["query"]["size"])`, `base64.StdEncoding.DecodeString`); a direct parameter passed through two private helpers still reports. `flowscope pr` still scans with all-params.

### Phase 10: Synth Corpus Expansion (Re-scoped)
**Goal**: The synth corpus has the statistical power to detect regressions and exercises the language constructs and framework sources that Phases 6 and 9 now model.
**Depends on**: Phases 6, 7, and 9 (corpus is re-scoped to the FRONT-03..05 constructs and built against the reworked source model)
**Requirements**: SYNTH-01, SYNTH-02
**Success Criteria** (what must be TRUE):
  1. Each of the five framework mirrors has n_vuln >= 39 and n_safe >= 39, includes fixtures using the FRONT-03..05 constructs, and `flowscope-eval power` confirms the sample sizes.
  2. Per-CWE strata for the 9 CWEs across python, javascript, typescript, and go exist with the paired vuln_01..08 / safe_01..08 matrix.
  3. Every new fixture passes the compilation, AST-uniqueness, gold-SARIF, and power gates in CI.
**Plans**: implemented in the gitignored synth checkout. Each of `python-flask`, `go-gin`, `java-spring`, `javascript-express`, and `csharp-aspnet` is 39 vulnerable and 39 safe. Python, JavaScript, TypeScript, and Go each have the eight-pair matrix on the nine taint CWEs (72 vulnerable and 72 safe added; taint pool 102 vulnerable / 99 safe). New interproc sinks receive an already-built value. Local gates passed: `py_compile`, `node --check`, `esbuild`, `gofmt`, AST uniqueness for the new files, synth gold contract tests, and `flowscope-eval power --margin 0.15 --fail-on-underpowered` (required n = 39, 0 underpowered strata on a sample-size report). `tests/fixtures/SYNTH_COMMIT` is `3e4e66fc4b6898b34e187572b50f68cb12a81814`. Published bench numbers stay the Phase 9 all-params baseline until the next rescore.

### Phase 11: Opt-in LLM Substrate & Spec Mining
**Goal**: An LLM layer exists that is off by default, deterministic on replay, runnable fully locally via Ollama, and clearly bounded in what leaves the machine; it can also mine library specs into reviewable YAML.
**Depends on**: Phase 9 (mined specs target the reworked source/sink model format); sequenced after Phase 10 so LLM work starts from a stable re-baselined corpus
**Requirements**: LLM-01, LLM-02, LLM-03, LLM-06, MODEL-06
**Success Criteria** (what must be TRUE):
  1. With the LLM flag/config off (the default), a scan makes no network calls and its output is bit-identical to the pre-LLM build.
  2. With the layer on and a local Ollama backend, a verdict request completes; a repeat run is served from a cache keyed by (finding, code context, model, prompt version) with no network access and identical results, and changing the model or prompt version invalidates the entry.
  3. Ollama is selectable alongside the OpenAI, Anthropic, and Gemini providers in `src/remediation/provider/*`.
  4. Docs state that no code or findings leave the machine unless the user selected a hosted provider, and the air-gapped Principle IV default is unchanged.
  5. Running spec mining on a library produces reviewable YAML that the rule loader does not read until a human-reviewed commit adds it to a rule pack.
**Plans**: implemented. `flowscope scan` does not call the layer, so a scan makes no provider call and its report is unchanged. `flowscope llm verdict` caches a verdict by finding, code context, model, and prompt version; a repeat run does not call the completer, and a different model or prompt version misses. `create_completer` selects `ollama` beside `openai`, `anthropic`, and `gemini`. Ollama is the default and stays on the host in `OLLAMA_HOST`. Hosted providers send the prompt off the machine only when named. `flowscope llm mine` writes framework-model YAML outside the rule pack. The file carries `flowscope-mined-unreviewed: true`, and the loader skips it until that marker is removed. A proposal is kept only when the call or parameter was in the Tree-sitter IR. See `docs/LLM.md`.

### Phase 12: LLM Semantic Detectors & FP Triage
**Goal**: Users who opt in get semantic detection for authorization-family CWEs and an annotate-only false-positive triage pass, with measured evidence of the precision gain and recall cost.
**Depends on**: Phase 7 (real-CVE set for measurement) and Phase 11 (LLM substrate)
**Requirements**: LLM-04, LLM-05
**Success Criteria** (what must be TRUE):
  1. With the layer enabled, semantic detectors for CWE-862, 863, 306, 287, 269, 352, and 276 produce findings from `context.rs` slices, and the detection rate on the 14 Python gold findings in these families is reported.
  2. The triage pass annotates findings and never removes them, and each annotated SARIF result records the verdict, model, and cache key.
  3. Precision gain and recall loss from triage on the real-CVE set are measured and published with numbers.
  4. With the layer off, SARIF output for the same inputs is unchanged from Phase 11.
**Plans**: implemented. `flowscope llm detect` runs semantic detectors for `CWE-862`, `CWE-863`, `CWE-306`, `CWE-287`, `CWE-269`, `CWE-352`, and `CWE-276` using `remediation::context` function slices (`extract_function_slice`, `detect_language`) without file paths in prompts and caches under `semantic-v1`. On the 14 Python gold findings and 11 negative controls (neutral filenames, `# GOLD:` markers stripped, local Ollama `qwen2.5-coder:7b`), measured detection rate is `9/14` (`0.6429`: CWE-269 `2/2`, CWE-276 `2/2`, CWE-862 `2/2`, CWE-287 `1/2`, CWE-306 `1/2`, CWE-352 `1/2`, CWE-863 `0/2`), precision `0.2571` (`FP = 26`), file-level `TN = 4/11`, `MCC = -0.2584`, `replay_all_from_cache: true`. `flowscope llm triage` annotates every SARIF result under `properties["flowscope.llmTriage"]` (`verdict`, `rationale`, `model`, `promptVersion`, `cacheKey`, `fromCache`) using `extract_sarif_result_slice` without ever deleting a finding. On the Phase 7 real-CVE feasibility set (`n=6`, `sample_size_too_small_for_headline: true`), baseline precision `0.1667` / recall `0.3333` / MCC `-0.5000` vs triaged scoring view (excluding `false_positive`) precision `0.1818` (`+0.0151` gain) / recall `0.3333` (`0.0000` loss) / MCC `-0.4848` (`+0.0152`). With the LLM layer off, `flowscope scan` sets `properties: None` (`skip_serializing_if`) so scan SARIF is unchanged. Evidence: `.planning/phases/12-llm-semantic-detectors-fp-triage/12-SUMMARY.md` and `12-EVAL-REPORT.json`.

## Progress

**Execution Order:**
Phases execute in numeric order: 5 → 6 / 7 (parallel) → 8 → 9 → 10 → 11 → 12

| Phase | Milestone | Plans Complete | Status | Completed |
|-------|-----------|----------------|--------|-----------|
| 1. Critical Architectural & Correctness Fixes (P0) | v0.4.3 | 3/3 | Complete | 2026-10-16 |
| 2. High-Impact Engine Modular Refactoring (P1) | v0.4.3 | 2/2 | Complete | 2026-10-16 |
| 3. Maintainability, DRY Consolidation & Sandbox Hardening (P2) | v0.4.3 | 2/2 | Complete | 2026-10-16 |
| 4. Polyglot Extensibility & Standalone Packaging (P3) | v0.4.3 | 2/2 | Complete | 2026-10-17 |
| 5. Honest Baseline, Probe Gate & CI Ops | v0.5.0 | 8/8 | Complete | 2026-12-01 |
| 6. Frontend Taint Fidelity | v0.5.0 | 1/1 | Complete | 2026-12-04 |
| 7. Real-World CVE Ground Truth | v0.5.0 | 1/1 | Complete | 2026-12-09 |
| 8. Go/JS/TS Rule-Pack Parity | v0.5.0 | 1/1 | Complete | 2026-12-01 |
| 9. Framework-Aware Source/Sink Model | v0.5.0 | 1/1 | Complete | 2026-12-02 |
| 10. Synth Corpus Expansion (Re-scoped) | v0.5.0 | 1/1 | Complete | 2026-12-03 |
| 11. Opt-in LLM Substrate & Spec Mining | v0.5.0 | 1/1 | Complete | 2026-12-03 |
| 12. LLM Semantic Detectors & FP Triage | v0.5.0 | 1/1 | Complete | 2026-12-03 |

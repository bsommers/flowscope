# Requirements: Flowscope v0.5.0 — Frontend Taint Fidelity, Real-World Ground Truth & Opt-in LLM Triage

**Defined:** 2026-11-16
**Source:** `docs/NEXT_MILESTONE_INPUT_PLAN.md` (agent-reported findings; reproduction is part of BASE-03)
**Core Value:** Deliver sub-25ms, zero-build interprocedural taint analysis with 100% SARIF dataflow trace fidelity and >85% precision across Python, JavaScript/TypeScript, and Go while upholding strict modular boundaries and zero-telemetry local execution.

**Owner decisions (2026-11-16):** lower headline numbers after re-baselining are accepted; an opt-in LLM layer is accepted (flag-gated, cached verdicts, local Ollama option, no default telemetry).

## v1 Requirements

### Honest Baseline (`BASE`)

- [x] **BASE-01**: README badge and `docs/BENCHMARK_REPORT.md` report precision/recall regenerated from current eval output (including negative controls) instead of hand-written figures; the badge value is produced by a script.
- [x] **BASE-02**: `eval/data/sample_primevul.jsonl` and `sample_diversevul.jsonl` are relabelled as synthetic smoke data (or replaced), and every "held-out" / "100% precision-recall" claim in `.planning/CHECKPOINT.md` and docs is corrected.
- [x] **BASE-03**: The Fable-reported rescoring (per-language P/R on the synth corpus) and the 60 handler probes are reproduced and committed as scripts, so baseline numbers are re-derivable by anyone.
- [x] **BASE-04**: `.planning/ROADMAP.md`, `STATE.md`, `CHECKPOINT.md` and `docs/BACKLOG.md` are consistent with the shipped v0.4.4–v0.4.6 history and this milestone.

### Frontend Taint Fidelity (`FRONT`)

- [x] **FRONT-01**: The 60 handler probes (Flask/Express/net-http source → command sink, one language construct each) run as a CI gate; baseline 25/60 detected (Python 9/24, JS 7/20, Go 9/16) and the gate fails on regression.
- [x] **FRONT-02**: Unknown expressions (`Expr::Other`) propagate the union of their children's taint, and unknown statements (`Stmt::Other`) recurse into nested blocks, instead of being treated as untainted.
- [x] **FRONT-03**: Python frontend lowers `elif` branches (currently dropped), `while`, augmented assignment (`+=`), `str.join`, `list.append`, lambdas/closures, and `match`.
- [x] **FRONT-04**: JS/TS frontend lowers `try`/`catch`, `await`, `for…of`, ternary, closures/callbacks, and `switch`.
- [x] **FRONT-05**: Go frontend lowers `switch`/`select`, closures (`func` literals), `range`, and compound assignment.
- [x] **FRONT-06**: After FRONT-02..05 the probe suite detects at least 90% of probes per language, and full-scan latency stays within the existing sub-25ms budget on the benchmark fixtures. Recall is met (`60/60`: Python 24/24, JavaScript 20/20, Go 16/16). Pre-`v0.5.0` engine optimization achieved `7.47 ms` on `interprocedural` and `17.63 ms` on the 60-probe suite (both `< 25 ms`), `26.80 ms` on `tests/fixtures/corpus/` (240 files), and `54.5–200.1 ms` on the expanded 242–331-file `synth@3e4e66f` corpora (`LATENCY_CEILING_MS = 25.0` unchanged).

### Real-World Ground Truth (`TRUTH`)

- [x] **TRUTH-01**: A repo-level CVE benchmark (vulnerable commit vs fixed commit) for Python, JS/TS, and Go is assembled from CVEfixes, the OSSF CVE benchmark, and/or PatchEval, with licences and provenance recorded.
- [x] **TRUTH-02**: The scorer matches on file + CWE with flow-step awareness (a finding counts when any step in its `codeFlows` hits the gold line), removing the double-counting where gold marks a helper's construction line but Flowscope reports the caller's sink line.
- [x] **TRUTH-03**: CWE-434 findings that carry a CWE-022 label at the gold line are resolved (rule label or gold mapping corrected) and covered by a regression test.
- [x] **TRUTH-04**: The matching rule is defined once and shared by `eval/` and `src/report/compare.rs`; a test asserts they agree on the same inputs.
- [x] **TRUTH-05**: Per-language precision, recall, and MCC on the real-CVE set are published alongside the synth results, with fixed vulnerable/fixed commits so runs are deterministic.

### Rule-Pack Parity (`RULE`)

- [x] **RULE-01**: `rules/go` and `rules/javascript` gain CWE-020, CWE-434, CWE-502, and CWE-918 rules; Go gains CWE-094; each rule has vuln and safe fixtures.
- [x] **RULE-02**: Per-CWE rule coverage is reported as a language × CWE matrix, and a test fails if a CWE supported for Python lacks an explicit "unsupported" marker for another language.
- [x] **RULE-03**: Go recall on the synth taint CWEs improves from the 14/34 baseline without precision falling below the re-baselined figure. Rescored on `bsommers/synth@9e90d89a`: Go taint-CWE recall 13/34 → 27/34, Go precision 0.4667 → 0.5714.

### Source/Sink Model Rework (`MODEL`)

- [x] **MODEL-01**: Corpus-fitted rules are replaced: `rules/python/cwe-079.yaml` no longer treats "any parameter" as a source or any `.write()` as an XSS sink, and plain file `f.write(content)` is not flagged CWE-079.
- [x] **MODEL-02**: Real framework sources (Flask/Django/FastAPI, Express/Koa, net/http/gin) are modelled instead of bare-parameter sources.
- [x] **MODEL-03**: Sinks are receiver-typed where the type is resolvable, and the `self.<field>` "source with no inflow" behaviour is fixed.
- [x] **MODEL-04**: The `sinks.rs` "private by underscore prefix" heuristic is replaced by an explicit, documented visibility rule.
- [x] **MODEL-05**: Sanitizer packs are expanded (Go 3 → broader, JS 6 → broader) with a fixture per sanitizer.
- [x] **MODEL-06**: Library specs can be added by optional LLM-assisted mining (IRIS-style) producing reviewable YAML; mined specs are never applied without a human-reviewed commit. `flowscope llm mine` writes the draft, and the loader skips a file that still has `flowscope-mined-unreviewed: true`.

### Opt-in LLM Layer (`LLM`)

- [x] **LLM-01**: An LLM layer is available only behind an explicit flag/config (default off); with it off, scans make no network calls and results are bit-identical to today. The entry point is `flowscope llm`. `flowscope scan` does not call it.
- [x] **LLM-02**: Verdicts are cached keyed by (finding, code context, model, prompt version) so repeat runs are deterministic and offline-replayable.
- [x] **LLM-03**: A local Ollama backend is supported alongside the existing OpenAI/Anthropic/Gemini providers in `src/remediation/provider/*`. Ollama is the default for `flowscope llm`.
- [x] **LLM-04**: Semantic detectors for authorization-family CWEs (862, 863, 306, 287, 269, 352, 276) reuse `context.rs` slicing; the 14 of 50 Python gold findings in these families are evaluated and the detection rate is reported. (`flowscope llm detect`; measured with local Ollama `qwen2.5-coder:7b`: 9/14 = 0.6429 detection rate, precision 0.2571, file-level TN 4/11.)
- [x] **LLM-05**: An LLM false-positive triage pass annotates (never silently deletes) findings; SARIF records the verdict, model, and cache key, and measured precision gain and recall loss are reported on the real-CVE set. (`flowscope llm triage`; measured with local Ollama `qwen2.5-coder:7b` on n=6 real-CVE feasibility set: precision 0.1667 -> 0.1818 (+0.0151 gain), recall 0.3333 (0.0000 loss), MCC -0.5000 -> -0.4848.)
- [x] **LLM-06**: No code or findings leave the machine unless the user selected a hosted provider; docs state this and the air-gapped Principle IV default is unchanged. See `docs/LLM.md`.

### Synth Corpus & CI (`SYNTH`, `OPS`)

- [x] **SYNTH-01**: Synth Phase 2 (five framework mirrors to n_vuln ≥ 39 and n_safe ≥ 39) is delivered, re-scoped to include the constructs from FRONT-03..05 and subject to the existing compilation, AST-uniqueness, gold-SARIF, and power gates. Pinned at `bsommers/synth@3e4e66fc4b6898b34e187572b50f68cb12a81814`.
- [x] **SYNTH-02**: Synth Phase 3 (per-CWE strata for 9 CWEs across python/javascript/typescript/go) is delivered with the paired vuln_01..08 / safe_01..08 matrix. Pinned at `bsommers/synth@3e4e66fc4b6898b34e187572b50f68cb12a81814`.
- [x] **OPS-01**: The `SYNTH_TOKEN` secret is configured on both GitHub repos and `bench.yml` clones synth successfully in CI. Both repos checked out `9e90d89a9080c36d5ceff6dafc197b6c34453a2c` and `bench-summary --check` passed on `8b94d8a`.

## v2 Requirements

### Languages

- **LANG-01**: Java frontend (OWASP Benchmark, CWE-Bench-Java, Juliet; synth `java`/`java-spring` corpora exist) — next language after this milestone.
- **LANG-02**: PHP frontend, then C#.

### Advanced Interprocedural Precision

- **ADV-01**: Path-sensitive predicate narrowing across compound boolean guards.
- **ADV-02**: Incremental file-watcher daemon mode.

## Out of Scope

| Feature | Reason |
|---------|--------|
| LAVA integration | No C frontend; LAVA bugs are mostly CWE-125/787; heavy PANDA/Postgres toolchain; synthetic-bug realism concerns. Revisit only if a C frontend becomes a goal (prefer Juliet/SARD then) |
| C/C++, Rust, Zig, Solidity, assembly frontends | Memory-safety classes need pointer/bounds/range analysis the name-flattened taint-summary IR cannot express |
| Any new language frontend in v0.5.0 | Each new frontend would inherit the FRONT gaps; sequenced after FRONT/RULE/MODEL |
| Default-on LLM or hosted LLM proxy / telemetry upload | Violates Principle IV; LLM is opt-in only |
| Regex/text fallback scanners | Violates Principle I |
| External compiler/typechecker invocation | Violates Principle II |

## Traceability

| Requirement | Phase | Status |
|-------------|-------|--------|
| BASE-01 | Phase 5 | Done |
| BASE-02 | Phase 5 | Done |
| BASE-03 | Phase 5 | Done |
| BASE-04 | Phase 5 | Done |
| FRONT-01 | Phase 5 | Done |
| OPS-01 | Phase 5 | Done |
| FRONT-02 | Phase 6 | Done |
| FRONT-03 | Phase 6 | Done |
| FRONT-04 | Phase 6 | Done |
| FRONT-05 | Phase 6 | Done |
| FRONT-06 | Phase 6 | Done (60/60 probes; 7.47 ms interproc / 17.63 ms probes `<25 ms`; 54–200 ms on 242–331-file synth) |
| TRUTH-01 | Phase 7 | Done (24 entries: 6 per language) |
| TRUTH-02 | Phase 7 | Done |
| TRUTH-03 | Phase 7 | Done |
| TRUTH-04 | Phase 7 | Done |
| TRUTH-05 | Phase 7 | Done (n=24; deterministic byte-identical) |
| RULE-01 | Phase 8 | Done |
| RULE-02 | Phase 8 | Done |
| RULE-03 | Phase 8 | Done (Go taint-CWE 27/34, precision 0.5714) |
| MODEL-01 | Phase 9 | Done |
| MODEL-02 | Phase 9 | Done |
| MODEL-03 | Phase 9 | Done |
| MODEL-04 | Phase 9 | Done |
| MODEL-05 | Phase 9 | Done |
| SYNTH-01 | Phase 10 | Done (`bsommers/synth@3e4e66f`) |
| SYNTH-02 | Phase 10 | Done (`bsommers/synth@3e4e66f`) |
| LLM-01 | Phase 11 | Done |
| LLM-02 | Phase 11 | Done |
| LLM-03 | Phase 11 | Done |
| LLM-06 | Phase 11 | Done |
| MODEL-06 | Phase 11 | Done |
| LLM-04 | Phase 12 | Done (`9/14` = `0.6429` Python auth detection rate, `qwen2.5-coder:7b`) |
| LLM-05 | Phase 12 | Done (`+0.0151` precision gain, `0.0000` recall loss on `n=6` real-CVE set) |

**Coverage:**
- v1 requirements: 33 total (BASE 4, FRONT 6, TRUTH 5, RULE 3, MODEL 6, LLM 6, SYNTH 2, OPS 1)
- Mapped to phases: 33
- Unmapped: 0 ✓

---
*Requirements defined: 2026-11-16*
*Last updated: 2026-11-16 after roadmap creation (traceability filled; coverage count corrected from 36 to 33)*

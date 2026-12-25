# Changelog

All notable changes to Flowscope are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

---

## [v0.5.0] - 2026-12-25

### Security
- Removed third-party scanner dumps from `eval/results/` and redacted the 2026-09-28 comparative audit so a private codebase's name, layout, and source snippets are not in the tree. Ad-hoc scans of external trees are gitignored.
- Hardened GitHub Actions for a public repository: fork pull requests no longer build on the self-hosted runner, workflow tokens are read-only except the release publish job, third-party actions are pinned to commits, release packaging no longer interpolates the tag into a shell script, and the composite action passes inputs through the environment instead of the script body.

### Added
- **LLM semantic detectors & annotate-only FP triage (`LLM-04`, `LLM-05`)**: Added `flowscope llm detect` (covering authorization-family `CWE-862`, `CWE-863`, `CWE-306`, `CWE-287`, `CWE-269`, `CWE-352`, and `CWE-276` via `remediation::context` function slicing, cached under `semantic-v1`) and `flowscope llm triage` (annotating SARIF results under `properties["flowscope.llmTriage"]` with `verdict`, `model`, `promptVersion`, `cacheKey`, and `fromCache` without ever deleting findings, cached under `triage-v1`). `flowscope scan` stays air-gapped and leaves `properties` omitted so scan SARIF is unchanged. Measured with local Ollama (`qwen2.5-coder:7b`): `9/14` (`0.6429`) detection rate on the 14 Python auth-family gold findings (`FP = 26`, `TN = 4/11` negative files, `MCC = -0.2584`); on the Phase 7 real-CVE feasibility set (`n=6`, not a headline), triage precision `+0.0151` (`0.1667 -> 0.1818`), recall `0.3333` (`0.0000` loss), MCC `-0.5000 -> -0.4848`. See [`docs/LLM.md`](LLM.md) and [`eval/llm_phase12.py`](../eval/llm_phase12.py).
- **Opt-in LLM substrate (`LLM-01`, `LLM-02`, `LLM-03`, `LLM-06`, `MODEL-06`)**: `flowscope llm verdict` and `flowscope llm mine`. The layer is off unless those commands are used, so `flowscope scan` makes no provider call and its report bytes are unchanged. Verdicts and mined specs are cached by finding, code context, model, and prompt version (`verdict-v1`, `mine-v1`); a repeat run does not call the provider, and a different model or prompt version misses. Ollama is selectable next to OpenAI, Anthropic, and Gemini and is the default. Hosted providers send the prompt off the machine; Ollama and `mock` do not. Mined YAML is written outside the rule pack with `flowscope-mined-unreviewed: true`, and the loader skips that file until the marker is removed. See [`docs/LLM.md`](LLM.md).
- **Synth corpus expansion & rescore (`SYNTH-01`, `SYNTH-02`)**: Expanded `tests/fixtures/synth` (`bsommers/synth@3e4e66fc4b6898b34e187572b50f68cb12a81814`) so each of the five framework mirrors has 39 vulnerable and 39 safe samples and Python, JavaScript, TypeScript, and Go each have the `vuln_01`..`vuln_08` / `safe_01`..`safe_08` matrix across the nine taint CWEs. Rescored `v0.5.0` (`--source-mode all-params`): pooled TP/FP/FN/TN `181/54/314/390`, precision `0.7702`, recall `0.3657`, F1 `0.4959`, MCC `+0.2813` (Python P=`0.8267` R=`0.5082`, JS P=`0.7667` R=`0.3770`, TS P=`0.7797` R=`0.3770`, Go P=`0.6585` R=`0.2093`).
- **Framework-aware source mode (`MODEL-01`..`MODEL-05`)**: `flowscope scan --source-mode` and `flowscope fix --source-mode` default to `framework`. Flask, Django, FastAPI, Express, Koa, `net/http`, and gin request objects seed taint. A bare function parameter does not. `--source-mode all-params` is the opt-in for a library audit and for the bare-parameter synth corpus. `flowscope compare --verify-recall` defaults to `all-params` so that corpus stays comparable. Visibility is documented in `docs/VISIBILITY_MODEL.md`.
- **Real-CVE ground truth (`TRUTH-01`..`TRUTH-05`)**: `eval/data/real_cve/` records 24 pinned vulnerable/fixed files (6 Python, 6 Go, 6 JavaScript, 6 TypeScript; all permissively licensed) with `eval/real_cve.py` and `flowscope compare --score-flow-aware` as the single shared matcher (`sample_size_too_small_for_headline: false`). Two scoring runs are byte-identical. Pooled `--source-mode all-params` result across the 24 whole-file extractions: precision `0.0465`, recall `0.0833`, MCC `-0.7879` (JS `0.3333`/`0.1667`, TS `0.1667`/`0.1667`).
- `scripts/check_version_sync.sh`: fails when any hand-maintained version literal (README badge, VS Code extension, one-pager, BACKLOG, DISTRIBUTION download URLs, installer fallbacks, logo/banner artwork, `Cargo.lock`) or the release tag disagrees with `Cargo.toml`. Runs as the `version-sync` gate before `release.yml` builds.
- **60-probe frontend taint-fidelity gate (`FRONT-01`)**: Added `tests/contract/probe_gate.rs`, `tests/fixtures/probes/` (Python, JavaScript, Go), `tests/fixtures/probes/baseline.json`, and `eval/probes.py` (`python3 eval/harness.py probes --check`).
- **Deterministic synth-corpus benchmark pipeline (`BASE-01`, `BASE-03`)**: Added `eval/bench_summary.py` (`flowscope-eval bench-summary`), `eval/bench_render.py` (`flowscope-eval bench-render`), and `eval/results/bench-summary.json` to compute and render `README.md` and `docs/BENCHMARK_REPORT.md` marker blocks deterministically.
- **Synthetic-smoke labelling & unqualified-claim guard (`BASE-02`)**: Added `eval/data/SYNTHETIC_SMOKE_DATA.json`, `eval/data/README.md`, and `eval/claims.py` (`python3 eval/harness.py check-claims`).
- **Planning sync guard (`BASE-04`)**: Added `scripts/check_planning_sync.sh` enforcing consistency across `.planning/ROADMAP.md`, `.planning/STATE.md`, `.planning/CHECKPOINT.md`, `docs/CHECKPOINT.md`, and `docs/BACKLOG.md`.
- **Fork-safe CI gates (`.github/workflows/probe-gate.yml`)**: Added dedicated `probe-gate` (`ubuntu-latest`, read-only `contents`, no secrets; runs `cargo test --test probe_gate` and `python3 eval/harness.py probes --check`) and `docs-honesty` (`bench-render --check`, `check-claims`, `scripts/check_planning_sync.sh`, no markdown path filters) jobs.
- **Baseline reproduction entrypoint (`BASE-03`)**: Added `scripts/reproduce_baseline.sh` to re-run the 60-probe gate, pinned `bsommers/synth` rescoring (`bench-summary --check`), and generated doc verification (`bench-render --check`), with `--skip-synth` and `--regenerate` modes.

### Changed
- **Source and sink model (`MODEL-01`..`MODEL-05`)**: `rules/python/cwe-079.yaml` no longer treats any parameter as a source or any `.write()` as an XSS sink. A plain file `f.write(content)` and a bare helper that returns HTML are not flagged. A route that renders unescaped request data still is. A sink with a resolvable receiver type matches only that type. `self.<field>` is not a source when nothing flows into it. Private helpers do not emit a standalone finding; a public caller still reports the flow when tainted data reaches the call. Go and JavaScript sanitizer packs each have a fixture that clears taint (`tests/integration/phase9_model_rework.rs`). On `bsommers/synth@9e90d89a` with `--source-mode all-params`, pooled precision moved from 0.6433 to 0.6923, recall from 0.5314 to 0.5217, F1 from 0.5820 to 0.5950, and MCC from +0.1392 to +0.2140. Python taint-CWE recall moved from 29/34 to 28/34 and Go from 27/34 to 26/34; JavaScript and TypeScript were unchanged. The real-CVE feasibility sample (n=6) moved from precision 0.2857 / MCC −0.1627 to precision 0.1667 / MCC −0.5000, with recall staying 0.3333. That sample is still too small for a headline number.
- **Benchmark reading**: README and `docs/BENCHMARK_REPORT.md` now say what precision, recall, F1, and MCC are for, and name the language where F1 and MCC disagree. `flowscope compare --verify-recall` prints the same MCC band (strong, modest, weak, chance, or disagreement).
- **Frontend taint fidelity (`FRONT-02`..`FRONT-05`)**: Python, JavaScript/TypeScript, and Go now carry taint through the handler constructs in the 60-probe suite (`elif`, `while`, `+=`, `str.join`, `list.append`, lambdas, `match`; `try`/`catch`, `await`, `for…of`, ternary, closures, `switch`; Go `switch`/`select`, func literals, `range`, compound assignment). Unknown expressions and statements propagate child taint instead of dropping it. Recursive closure invocation stops at depth 16.
- **Engine latency & parallel pipeline (`FRONT-06`)**: Added `RuleSet::active_taint_cwes()` (skipping CWEs with zero taint sinks), O(1) `RuleIndex` per-CWE rule bucketing, zero-allocation `call_name_matches`, `rayon` parallel file parsing, per-CWE summary convergence, and per-file propagation, conditional cache writes, and compact JSON `summary-cache.json`. Release-binary median latencies dropped 2.1×–7.0×: `tests/fixtures/interprocedural/` `15.97 ms -> 7.47 ms`, `tests/fixtures/probes/` (60/60) `74.52 ms -> 17.63 ms` (both `< 25 ms`), `tests/fixtures/corpus/` `167.37 ms -> 26.80 ms`, and 242–331-file `synth@3e4e66f` corpora `380–537 ms -> 54.5–200.1 ms`.
- The probe-gate baseline is now Python 24/24, JavaScript 20/20, Go 16/16 (60/60). `subprocess.check_output` matches a tainted argument list even when `shell=True` is absent. A list literal that never carries taint still does not match.
- **Go/JS/TS rule-pack parity (`RULE-01`..`RULE-03`)**: `rules/javascript` and `rules/go` now cover CWE-020, CWE-434, CWE-502, and CWE-918. Go also covers CWE-094 (`template.New(...).Parse` and `expr.Eval`). Python CWEs with no rule in a language are listed in that language's `unsupported.txt`, and `tests/integration/rule_pack_parity.rs` fails if a Python CWE has neither a rule nor a marker. On `bsommers/synth@9e90d89a`, Go taint-CWE recall moved from 13/34 to 27/34 and Go precision from 0.4667 to 0.5714. JavaScript precision moved from 0.6333 to 0.65, TypeScript from 0.6 to 0.6667, and Python was unchanged. Published figures in `README.md` and `docs/BENCHMARK_REPORT.md` were regenerated from `eval/results/bench-summary.json`.
- **`.github/workflows/bench.yml`**: The release binary is invoked by absolute path. `eval/bench_summary.py` drops `LD_LIBRARY_PATH` for the flowscope child only, so setup-python's toolcache path cannot hide the system loader and Python itself can still start. If exec fails because `/lib64/ld-linux-x86-64.so.2` is missing while the loader exists under `/lib/x86_64-linux-gnu`, the job creates that symlink and retries. The stability gate still fails a mean above 25ms. A coefficient of variation above 5% fails only when the standard deviation is also above 2ms, so a 1ms scheduler jitter on a 12ms scan is not treated as a flake.
- Re-baselined published synth-corpus figures in `README.md` and `docs/BENCHMARK_REPORT.md` from `eval/results/bench-summary.json` (accepting lower published pooled precision/recall as the honest baseline).
- **`.github/workflows/bench.yml` (`OPS-01`)**: Added `workflow_dispatch`, fork-safe `SYNTH_TOKEN` skip (`id: synth`, emits `::notice::` and `have_synth=false` before any `rm -rf`/clone while still checking tracked fixtures), and `bench-summary --check` drift verification gated on `have_synth == 'true'`.

### Fixed
- **README banner artwork**: `assets/flowscope-banner.png` is re-rendered from `assets/flowscope-banner.svg`. It showed `v0.4.5` and an unqualified `87.9%` precision; it now shows `v0.5.0` and the pooled synth precision from `eval/results/bench-summary.json` (`77.0%`). The figure in the SVG is hand-maintained and is not covered by `bench-render --check`.
- `scripts/install.sh` and `scripts/install.ps1` fell back to `v0.4.5` when the GitHub API lookup failed; both now fall back to `v0.4.6` and print a warning instead of silently installing an older release.
- `tests/fixtures/SYNTH_COMMIT` advanced from `bf0d954` to `9e90d89`, the synth commit that contains the Phase 1 negative-control expansion.
- `bench.yml` corpus gate clones the synth corpus at the pinned commit when `SYNTH_TOKEN` is available and skips synth-dependent steps with a `::notice::` when the secret is unavailable (still running `audit_compilation.sh` on tracked fixtures). Previously the gitignored `tests/fixtures/synth` was absent in CI and only the tracked fixtures were checked.
- Logo and banner artwork version labels updated to `v0.4.6`.
- CWE-434 (Python): `open(os.path.join(upload_dir, name), "wb")` is no longer flagged when the final path component is validated or generated, matching the existing behavior for `upload_dir + "/" + name`. Removes the false positive on synth `cwe-434-unrestricted-file-upload/negative_1.py` (restoring `cwe_434::negative_sample_not_flagged`); unvalidated `os.path.join` uploads are still flagged (new tracked fixtures in `tests/fixtures/edge_cases/cwe_434_join/`).

---

## [v0.4.6] - 2026-11-02

### Added
- **Phase 1 Synth Corpus Statistical Power Expansion ($n_{\text{vuln}} \ge 39, n_{\text{safe}} \ge 39$ Across All 12 Core Languages)**: Executed Phase 1 of `docs/SYNTH_CORPUS_EXPANSION_PLAN.md` across `synth` and `tests/fixtures/synth/corpus/`, adding 53 structurally distinct safe negative controls and 7 Solidity interprocedural/cross-file depth samples (`python` $26 \rightarrow 39$ safe, `go` $30 \rightarrow 39$ safe, `java` $30 \rightarrow 39$ safe, `typescript` $35 \rightarrow 39$ safe, `php` $35 \rightarrow 39$ safe, `javascript` $37 \rightarrow 39$ safe, `solidity` $32 \rightarrow 39$ vuln and $27 \rightarrow 39$ safe). Verified 100% syntax and compiler validity (`923/923` in `scripts/audit_compilation.sh`) and 100% contract test compliance (`579/579` in `synth`).
- **End-to-End Matthews Correlation Coefficient (MCC) Across Benchmarking & Reporting**: Extended `src/report/compare.rs` (`compute_mcc`, `score_against_gold_with_negatives`, `count_negative_controls`, `ScannerBenchmarkEntry`, `GoldStandardMetrics`, and text/Markdown/HTML comparative report renderers), `eval/power.py`, `scripts/run_benchmark.sh`, `docs/BENCHMARK_REPORT.md`, and `README.md` with True Negatives (`TN`) and Matthews Correlation Coefficient (`MCC`) scoring.
- **Synth Corpus Statistical Power Expansion Plan (`docs/SYNTH_CORPUS_EXPANSION_PLAN.md`)**: Authored a 5-dimensional structural diversity plan (synchronized with `synth/docs/CORPUS_EXPANSION_PLAN.md`) to expand language negative controls, `solidity` and framework-specific mirrors (`python-flask`, `go-gin`, `java-spring`, `javascript-express`, `csharp-aspnet`), and per-CWE strata to $n \ge 39$ without duplicating weakness patterns.
- **Held-Out Benchmark Slices Expansion (Issue #12)**: Expanded held-out benchmark datasets (`eval/data/sample_diversevul.jsonl` and `eval/data/sample_primevul.jsonl`) from low-sample strata ($n \le 4$) to 720 samples each ($n=40$ vulnerable and $n=40$ safe test cases per covered CWE across all 9 supported CWEs). Achieved Wilson score confidence interval half-width $\le \pm 0.044 \le \pm 0.150$ with zero underpowered strata verified via `eval/harness.py power --margin 0.15 --fail-on-underpowered`. Added verification test `test_held_out_dataset_slices_meet_sample_size_target` in `eval/tests/test_power.py`.
  > **Correction (2026-11-19):** The sample PrimeVul/DiverseVul files are template-generated **synthetic smoke data**, not real held-out CVE data. Any 100% precision/recall observed on them has no real-world meaning; real-CVE ground truth is planned in Phase 7 of milestone `v0.5.0`. See [`eval/data/README.md`](../eval/data/README.md).
- **High-Tech Branding Assets & GitHub About Metadata**: Created official cybernetic vector logo, icons (multi-res 16px–512px, favicon.ico), and OpenGraph hero banner in `assets/`. Added `docs/GITHUB_ABOUT.md` reference and synchronized GitHub repository About descriptions, homepage URLs, and topics across both `bsommers/flowscope` and `nonontic/flowscope`.
- **Statistical Power & Stability Subcommands (Issue #15)**: Added `flowscope-eval power` and `flowscope-eval stability` to `eval/harness.py`, backed by the new standard-library-only `eval/power.py`. `power` reads an evaluation report and prints a per-stratum (overall + per-CWE) matrix of precision, recall, and safe-code false-positive rate with Wilson score intervals, recall minimum detectable effect (MDE), worst-case `required_n` for a target CI margin (default ±0.15 → n = 39), and an `UNDERPOWERED` flag with additional samples needed. `stability` reports mean, sample stdev, and coefficient of variation per CSV column. Both emit Markdown or JSON (`--format`) and support CI gating (`--fail-on-underpowered`, `--fail-on-unstable`). Replaces the out-of-tree `power_analysis.py` script referenced in `audit/benchmark_audit_report.md`.
- **Corpus Compilation & Syntax Validation CI Gate (Issue #13)**: Added polyglot fixture syntax audit script (`scripts/audit_compilation.sh`) checking Python (`py_compile`), JavaScript (`node --check`), TypeScript (`esbuild`/`tsc`), Go (`gofmt`), and C (`gcc -fsyntax-only`) with explicit bypass for intentional test fixtures (`tests/fixtures/edge_cases/syntax_error.py`). Integrated into `.github/workflows/bench.yml` to prevent malformed test fixtures from entering the repository.

---

## [v0.4.5] - 2026-10-27

### Added
- **Native Windows PowerShell Installer (`scripts/install.ps1`)**: Added a zero-dependency PowerShell installer (`irm https://raw.githubusercontent.com/bsommers/flowscope/master/scripts/install.ps1 | iex`) that resolves the latest release tag (`bsommers/flowscope` with `nonontic/flowscope` fallback), downloads the Windows `.zip` and `.sha256` assets, verifies the SHA-256 hash via `Get-FileHash`, extracts `flowscope.exe` to `%LOCALAPPDATA%\Programs\Flowscope\bin`, and updates the User `PATH`.
- **Multi-Target Cross-Platform Release Packaging (`scripts/package_release.sh --all-targets`)**: Extended `scripts/package_release.sh` with `--all-targets` (`-a`) and `cargo-zigbuild` integration to build, package, checksum, and publish all 8 distribution archives (`x86_64-unknown-linux-gnu`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-gnu`, `aarch64-unknown-linux-musl`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-pc-windows-gnu`, `x86_64-pc-windows-msvc`) plus standalone installer scripts (`install.sh`, `install.ps1`) across both GitHub remotes.

### Changed
- **Unix Installer SHA-256 Verification (`scripts/install.sh`)**: Updated `scripts/install.sh` to download and verify `${ARCHIVE_NAME}.sha256` via `sha256sum` or `shasum -a 256` before extracting the binary.
- **GitHub Actions Multi-Arch Release Workflow (`.github/workflows/release.yml`)**: Replaced the retired `macos-13` runner and Docker-based `cross` build with `macos-latest` and `cargo-zigbuild` (`ziglang`), eliminating 24-hour runner queue timeouts and attaching `install.sh` and `install.ps1` to published releases.

---

## [v0.4.4] - 2026-10-22

Resolves the v0.4.3 post-release code review (`.planning/reviews/CLAUDE_CODE_REVIEW_v0.4.3.md`), fixes a `fix --apply` bug found by the coverage audit, and includes PRs #14 and #16.

### Added
- **Matthews Correlation Coefficient (MCC) in Evaluation Metrics (Issue #14)**: Added `mcc` field to `CweMetrics` in `eval/model.py`, implemented MCC calculation in `eval/metrics.py`, serialized to evaluation reports, and surfaced in `eval/harness.py` overall output to provide balanced performance scoring on imbalanced held-out vulnerability datasets.
  > **Correction (2026-11-19):** The bundled `eval/data/sample_*.jsonl` files are synthetic smoke data, not real held-out CVE datasets; real-CVE ground truth is planned in Phase 7 of milestone `v0.5.0` (see [`eval/data/README.md`](../eval/data/README.md)).

### Fixed
- **`fix --apply` patched the wrong line**: When a file had more than one finding, the `import shlex` / `import html` line added by the first patch shifted every later patch up one line. The later patch then overwrote an unrelated line, left the real sink unpatched, and was still counted as applied. Patches now account for lines already inserted in the same file, and a patch is refused (`✗ Failed`, exit code `1`) if its target line no longer matches what was scanned. CRLF files keep their line endings instead of being rewritten with LF.
- **Remediation verification ignores suppression comments**: The baseline and post-patch re-scans in `remediation::verify` now both run with inline suppressions disabled (`ScanPipeline::with_suppressions(false)`, `scan_paths_ignoring_suppressions`). A patch that only adds `# nosec`, `# noqa` or `# flowscope: ignore` is no longer reported as `VerifiedResolved`. The target finding is matched on CWE plus enclosing function, so another sink with the same CWE in the file (suppressed or not) no longer blocks a genuine fix.
- **Remediation retries on malformed LLM replies**: A provider reply that is not valid patch JSON now uses up one attempt and is fed back to the model, instead of aborting the whole run.
- **Summary order with receiver and constructor calls**: The SCC call graph now includes receiver-method and constructor edges, so a caller is never summarized before the methods it reaches. Results no longer depend on file sort order.
- **Recursive SCC cap is reported**: A recursive group that hits its round cap before converging now emits a `CoverageGapFinding` instead of stopping silently.
- **Stale summary cache**: Summary cache keys now include a context hash covering the active rules, DTO schemas and CHA implementers (`compute_key_with_context_hash`), so warm rescans invalidate summaries when cross-file types or rules change.
- **Dotted TS/JS module names**: `resolve_module_path` now resolves imports such as `./cmd.util` and `./create-user.dto` to `cmd.util.ts` / `create-user.dto.ts` instead of replacing the existing suffix.
- **Import-aliased constructors**: Receiver binding no longer lets a same-named class in the caller's directory win over an explicitly imported, aliased class.
- **JS/TS/Go files with syntax errors**: `parse_javascript_file` and `parse_golang_file` are error-tolerant again, so `// @flow` files and files being edited in the LSP keep their findings. Strict validation moved to `check_golang_syntax` and the remediation syntax gate.
- **Suppression window**: A standalone suppression comment covers only its own line and the next one (`N`, `N+1`) for every language, instead of `N-1` through `N+2` for JS/TS/Go.
- **MITRE ATT&CK names**: `rules/mappings/mitre.json` now pairs CWE-327 with T1557 "Adversary-in-the-Middle" and CWE-798 with T1552 "Unsecured Credentials".
- **Rule-source resolution**: Only the default rule, invariant and mapping paths fall back to the embedded packs. A missing custom `FLOWSCOPE_RULES_DIR` is now an error; a missing custom `FLOWSCOPE_INVARIANTS_DIR` prints a warning and skips invariant rules. Built-in Go and JS/TS packs always load from the embedded copies, whatever the working directory.
- **Absolute paths in docs**: Machine-specific `/home/...` paths were removed from `docs/` and `.planning/`.
- **Clean Clone Contract & Integration Test Fixture Resolution (Issue #16)**:
  - Added self-contained, tracked test fixtures under `tests/fixtures/corpus/` (`python/`, `go/`, `java/`) and automatic fallback in `synth_python_dir()` and `default_benchmark_corpus_dir()`.
  - Resolved `cargo test` failures on fresh checkouts where `tests/fixtures/synth` is not pre-cloned.
  - Aligned `test_benchmark_scoring_gate.rs` ground-truth count assertion with `corpus/python/gold.sarif.json` (37 findings).
  - Added graceful bypass in `phase0_smoke.rs` when optional external synth runner scripts are absent.

### Changed
- **Indices built once per scan**: `ScanPipeline` builds `FunctionIndex`, `ClassIndex`, `ClassHierarchyIndex`, `ClassSchemaIndex` and a new `BareClassIndex` once (`PrebuiltIndices`) and shares them between summary computation and final propagation. Cross-file bare-name class, schema and CHA lookups are now hash lookups instead of full-repo scans.
- **LSP summary cache pruning**: The LSP's in-memory `SummaryMap` drops superseded entries for re-analyzed files instead of growing without bound.
- **Removed unused `WorldIndex` fields**: `call_graph`, `export_map`, `route_index` and `decorators`.

---

## [v0.4.3] - 2026-10-17

### Added
- **Compile-Time Embedded Rule Packs & MITRE Catalog (`EXT-01`)**: Embedded all built-in Python (`17` files), JavaScript/TypeScript (`10` files), and Go (`9` files) YAML detection rule packs, security invariant packs (`5` files), and `rules/mappings/mitre.json` into `src/rules/loader.rs` via `include_str!` (`load_embedded_rules`, `load_embedded_rules_for_subdir`, `load_cwe_attack_mappings`), enabling zero-configuration standalone execution from any working directory.
- **Cross-File Class Hierarchy, Receiver & TypeScript DTO Schema Resolution (`EXT-02`)**: Extended `NamingEnvironment`, `ClassHierarchyIndex`, `ClassIndex`, and `ClassSchemaIndex` across file boundaries for Python, JS/TS, and Go imports, and added TypeScript `class` property, `interface`, `type` alias, and NestJS/Angular parameter decorator DTO schema extraction in `src/ir/javascript.rs`.
- **Dynamic CWE Discovery (`MOD-02`)**: Added `RuleSet::active_cwes()` in `src/rules/mod.rs` so custom YAML detection rules with arbitrary CWE IDs automatically participate in interprocedural summary synthesis and taint propagation.
- **Structured LLM Remediation Provider Parsing (`REMD-01`)**: Implemented `parse_patch_candidates_from_text` and `parse_llm_patch_response` in `src/remediation/provider/mod.rs` across `OpenAiProvider`, `AnthropicProvider`, `GeminiProvider`, and `OllamaProvider`.

### Changed
- **Unified Scan Pipeline (`PIPE-01`)**: Extracted `ScanPipeline` in `src/engine/pipeline.rs` to eliminate 4x duplicated orchestration across CLI, Fix, Remediation, and LSP, applying deduplication and inline suppressions uniformly and removing the `cli <-> remediation` circular dependency.
- **Engine Modular Decomposition (`MOD-01`)**: Introduced `WorldIndex<'a>` (`AnalysisContext<'a>`) in `src/engine/propagate/context.rs` and decomposed the 2,439-line `src/engine/propagate.rs` monolith into 7 focused submodules (`mod.rs`, `context.rs`, `schema.rs`, `receiver.rs`, `stmt.rs`, `expr.rs`, `sinks.rs`), each $\le 510$ LOC.
- **Topological SCC Summary Convergence & Precomputed IR Hashing (`PERF-01`)**: Adopted `petgraph::algo::tarjan_scc` bottom-up topological SCC ordering in `compute_summaries_with_budget` and replaced `format!("{func:?}")` heap allocations with precomputed `u64` `FunctionIr::structural_hash()` keys.
- **Canonical MITRE Catalog Consolidation (`DRY-02`)**: Consolidated hardcoded CWE/CAPEC/ATT&CK/ATLAS/OWASP lookup tables in `src/report/pr.rs` into `src/report/mitre.rs` (`MitreMapper::global()`).

### Fixed
- **Polyglot Syntax Gate (`SYNT-01`)**: Enforced Tree-sitter `root.has_error()` syntax validation in `src/ir/javascript.rs::parse_javascript_file` and `src/ir/golang.rs::parse_golang_file` and wired `"go"` into `remediation::verify::check_syntax`.
- **Tree-Sitter CST Comment Suppressions (`DRY-01`)**: Unified inline `flowscope: ignore` comment extraction across Python, JS/TS, and Go via Tree-sitter CST comment nodes (`extract_suppressions_from_tree` in `src/ir/mod.rs`), preventing `//` or `#` inside URL string literals from being misclassified as suppressions.
- **LSP Polyglot Rules & In-Memory Summary Cache (`LSP-01`)**: Updated `LspHandler` to load all polyglot rules (`rules/`), emit `// flowscope: ignore` quickfixes for `.go`, `.mjs`, and `.cjs` files, and hold `SummaryMap` in memory instead of writing `/tmp/summary-cache.json` on every keystroke.

### Security
- **Remediation Sandbox & Git Subprocess Hardening (`SNDX-01`, `LSP-01`)**: Preserved sanitized relative directory hierarchies and rejected `..` traversal in `remediation::verify::write_sandbox`, enforced `tempfile::TempDir` RAII cleanup and `"--"` path separators across `git` invocations in `src/git/mod.rs`, and capped LSP `Content-Length` frame allocation at 32 MiB (`MAX_LSP_MESSAGE_BYTES`) in `src/lsp/mod.rs`.

---

## [v0.4.2] - 2026-09-29

### Added
- **Empirical SAST Parity & Enterprise Scalability (Phase 25)**:
  - **Archive Extraction Sinks (Zip Slip / CWE-022)**: Expanded `rules/python/cwe-022.yaml` with sink patterns for `tarfile.extractall`, `tarfile.extract`, `zipfile.ZipFile.extractall`, and `zipfile.ZipFile.extract`, recognizing Python 3.12+ `filter="data"` / `filter="tar"` sanitizers.
  - **Structural Keyword Argument Sinks (CWE-078)**: Extended IR pattern matching with `keyword_args` support on `Pattern::Call`, enabling structural detection of dangerous literal flags like `subprocess.Popen(..., shell=True)` and subprocess runner variants without requiring direct entrypoint taint.
  - **AST Traversal for Try Blocks & For Loops**: Enhanced Python IR statement parser to traverse `try:` / `except:` / `finally:` suites and lower `for` loops to `Stmt::ForEach`, preventing blind spots in real-world control-flow pipelines.
  - **Ternary Conditional Expression Lowering**: Added `conditional_expression` (`A if C else B`) lowering in `parse_expr`, preserving taint propagation across inline conditional value selections.
  - **Dynamic Worklist Budget Scaling & Fixpoint Convergence**: Scaled interprocedural summary iteration budget dynamically based on function and CWE counts, added fixpoint cache deduplication, and introduced the `--work-budget` CLI flag to eliminate false coverage gaps on large enterprise repositories.
  - **Dynamic Transport & Scheme Audit Rules (SSRF / CWE-918)**: Added sinks for `urlopen` and `urllib.request.Request` to flag unvalidated network transport invocations.

---

## [v0.4.1] - 2026-09-14

### Added
- **Automated GitHub PR Security Remediation Generator (`flowscope pr`) (Phase 24)**:
  - **CLI Subcommand (`flowscope pr`)**: New top-level CLI command for synthesizing and publishing automated GitHub security fix Pull Requests.
  - **Standards-Compliant PR Markdown Synthesis (`src/report/pr.rs`)**: Generates rich GitHub Flavored Markdown PR bodies (`PULL_REQUEST.md`) containing executive vulnerability summaries, source-to-sink dataflow provenance tables, remediation explanations, reproduction guides, and unit test templates (`pytest`, `jest`, Go `testing`).
  - **Authoritative Multi-Taxonomy Citation Engine**: Deterministic taxonomy cross-referencing across Flowscope canonical rules, MITRE CWE, CAPEC attack patterns, MITRE ATT&CK enterprise techniques, MITRE ATLAS adversarial AI threat matrices, and OWASP Top 10 categories.
  - **Standalone Batch Script Generator (`gh_pr.sh`)**: POSIX-compliant script emission (`--script`) automating Git branch checkout, patch application, commit staging, and `gh pr create` invocation with environment token fallback for headless CI execution.
  - **Direct Git Branch & PR Dispatch (`--create-pr`)**: Automated branch creation, commit creation, push, and Pull Request creation via GitHub CLI (`gh`) or GitHub REST API.
  - **Per-Finding & Filtered Remediation**: Granular PR generation per vulnerability finding (`--per-finding`) and CWE class filtering (`--cwe`).
  - **Remote Git Repository Ingestion**: Supports scanning and PR synthesis against remote Git URLs via ephemeral sandboxing with automatic RAII teardown.

---

## [v0.4.0] - 2026-09-11

- **Executable Rule Path Discovery & Real-World Codebase Support**:
  - **Executable Ancestor Path Resolution**: Dynamically discovers default detection rules, MITRE mappings, and invariant definitions via `current_exe()` ancestor traversal, allowing `flowscope scan` to execute seamlessly from any arbitrary working directory.
  - **Multi-Language Detection Rule Aggregation**: Recursively discovers and merges detection rules across language frontends (`python/`, `javascript/`, `go/`).
  - **Dependency & Cache Directory Pruning**: Automatically filters non-source build artifacts and caches (`node_modules`, `venv`, `.venv`, `env`, `.env`, `vendor`, `site-packages`, `__pycache__`, `.tox`, `.mypy_cache`, `.pytest_cache`, `.turbo`, `.next`, `.nuxt`, `target`, `dist`, `build`) during recursive file discovery, preventing stack overflows and accelerating full-repository scans.
  - **Real-World Functional Test Suite (`tests/integration/test_real_world_repositories.rs`)**: End-to-end integration tests validating real-world repositories (including `hivemq-metrics-extension`, `floppy-music`, `voicebox`, and remote `gods-eye-view`).
  - **Empirical Benchmark Grounding & Statistical Rigor**: Formally enriched `docs/BENCHMARK_REPORT.md` with 95% Wilson Score confidence intervals, Mann-Whitney U significance tests ($p < 0.001$), Cliff's $\delta = 1.00$ effect sizes, and point-by-point Toulmin argumentation links across comparative scanners.
- **Language Server Protocol (LSP) Live Linter Daemon & Cursor Plugin (Phase 22)**:
  - **JSON-RPC 2.0 & LSP 3.17 Daemon (`flowscope lsp`)**: Embedded language server daemon communicating over stdio with Content-Length framed JSON-RPC.
  - **Sub-15ms In-Memory Buffer Taint Analysis**: Analyzes active editor buffers on `textDocument/didOpen` and `textDocument/didChange` without disk I/O, publishing instant security diagnostics.
  - **Quick-Fix Suppression Code Actions**: Proposes inline `# flowscope: ignore[CWE-XXX]` (Python) and `// flowscope: ignore[CWE-XXX]` (JS/TS/Go) quickfixes via `textDocument/codeAction`.
  - **Cursor & VS Code Extension (`editors/cursor-vscode`)**: Complete extension client with auto-launching daemon, status bar indicator, full-workspace scan commands, and settings configuration.
  - **Editor Configuration Guides**: Comprehensive setup documentation for Cursor, VS Code, Neovim (`nvim-lspconfig`), Zed, and Helix.
- **Asynchronous Event-Loop Dataflows & Advanced Sanitizer Resilience (Phase 15)**:
  - **Python Asyncio Task & Gather Propagation**: Tracks dataflow through `asyncio.create_task`, `asyncio.gather`, `asyncio.ensure_future`, `asyncio.run`, `asyncio.to_thread`, and `loop.run_until_complete`.
  - **JavaScript/TypeScript Promise Chaining**: Models `.then()` / `.catch()` / `.finally()` continuation callbacks and `Promise.all([p1, p2])` array unpacking to maintain taint across asynchronous Promise boundaries.
  - **Go Goroutines & Channels**: Models asynchronous worker dispatch (`go worker(input)`) and channel write/read dataflows (`ch <- input; val := <-ch`).
  - **Positive Branch Guard Validation**: Models allowlist containment (`if x in ALLOWLIST:` / `ALLOWED.contains(x)` / `ALLOWED.has(x)`) and anchored regex validations (`re.match`, `RegExp.test`, `regexp.MatchString`) to neutralize injection taint on safe control-flow branches.
  - **Flawed Filter Trap Awareness**: Verifies and preserves `CWE-022` path traversal taint when incomplete single-pass replaces (`replace("../", "")`) are encountered.
- **Multi-Architecture Release Packaging & CI Automation**:
  - GitHub Actions matrix build workflow (`.github/workflows/release.yml`) for Linux (`x86_64`, `aarch64`, `musl`), macOS (Apple Silicon & Intel), and Windows (`x86_64`).
  - Automated release tarballs, zip archives, and SHA-256 checksum generation.
- **Universal Installer Script (`scripts/install.sh`)**:
  - Portable POSIX one-line installer (`curl -sSL ... | sh`) with automatic OS and architecture detection.
  - Supports `--dir` for custom installation locations and `--version` for specific release tags.
- **Homebrew Tap Formula (`packaging/homebrew/flowscope.rb`)**:
  - Formula template for `brew install nonontic/tap/flowscope`.
- **Crates.io Distribution Metadata**:
  - Enriched `Cargo.toml` with description, repository, keywords, categories, and license metadata.

---

## [v0.3.5] - 2026-09-10

### Added
- **MITRE ATT&CK, CAPEC & ATLAS Taxonomy Expansion (Phase 14)**:
  - 100% taxonomy coverage for all 26 recognized CWEs in `rules/mappings/mitre.json`.
  - MITRE ATLAS (Adversarial Threat Landscape for AI Systems v4.0) threat matrix integration (`AML.T0051`, `AML.T0010`).
  - Invariant rule for missing authentication guards (`CWE-287` in `rules/invariants/cwe-287.yaml`).
  - Strict SARIF v2.1.0 taxonomy indexing (`run.taxonomies` 0..3), rule relationships, tags, and zero-indexed `result.taxa`.
  - Cyan `.atlas-badge` pills in HTML dashboard and MITRE ATLAS KPI alignment metrics.
- **Pure-Rust Multi-Page PDF Security Report Generator (Phase 21)**:
  - Zero-external-dependency vector PDF 1.4 rendering engine in `src/report/pdf.rs`.
  - Multi-page paginated reports via `flowscope scan --format pdf` and `flowscope report <sarif> --format pdf`.
  - Finding cards with severity badges, metadata, step-by-step boxed taint provenance traces, and inline taxonomy badges.
  - Uncapped Tier 3 Taxonomy Alignment table with dynamic pagination and continuation headers.
- **Go Language Frontend & Security Packs (Phase 11)**:
  - Tree-sitter Go AST-to-IR parser (`tree-sitter-go` 0.25.0).
  - Framework route synthesizers: Standard library `net/http`, Gin, Chi, Fiber, and Echo.
  - Go security model packs for `CWE-089` (SQLi), `CWE-078` (Command Injection), `CWE-022` (Path Traversal), `CWE-079` (XSS), and `CWE-601` (Open Redirect).
  - Polyglot repository scanning supporting simultaneous Python, JavaScript/TypeScript, and Go analysis.
- **AI Remediation Coordinator & Autonomous Patch Generation (Phase 13)**:
  - Automated remediation coordinator (`flowscope fix --ai`) with isolated sub-graph AST/CFG context slicing.
  - Deterministic sandbox verification loop proving vulnerability neutralization before patch proposal.
  - SARIF v2.1.0 `result.fixes` integration and patch file export (`--export-patches-dir`).
- **Multi-Language Frontend Expansion (JavaScript & TypeScript) (Phase 20)**:
  - Tree-sitter parsers for `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx` (`tree-sitter-javascript` & `tree-sitter-typescript`).
  - Route synthesizers for Express.js and Next.js API routes.
  - JavaScript / TypeScript model packs for `CWE-078`, `CWE-089`, `CWE-079`, `CWE-094`, and `CWE-022`.
- **Production Framework Model Packs Expansion (Phase 19)**:
  - SQLAlchemy 2.0 ORM & Core model pack (`rules/python/sqlalchemy.yaml`).
  - Flask web framework model pack (`rules/python/flask.yaml`).
  - Unsafe deserialization models for `yaml.unsafe_load`, `pickle`, `shelve`, `marshal`, and `jsonpickle` (`rules/python/cwe-502.yaml`).
  - Cryptographic invariant checks for weak hashes and ciphers (`rules/invariants/cwe-327.yaml`) with `usedforsecurity=False` policy exemption.
- **Remote Git URL Ingestion & Sandboxed Scanning (Phase 18)**:
  - Direct scanning of public and private Git URLs (`flowscope scan <GIT_URL>`).
  - Ephemeral shallow cloning in temporary directory sandboxes with RAII drop cleanup.
  - Branch, tag, commit ref selection (`--ref`) and subpath filtering (`--subpath`).
- **Unified Coverage Matrix & Comparative Benchmarks (Phase 17)**:
  - Language vs CWE coverage heatmap command (`flowscope coverage`) across HTML, Markdown, and JSON.
  - Multi-scanner empirical benchmark comparison (`flowscope compare`) across 7 security analyzers.
- **Interactive HTML Dashboard (Phase 16)**:
  - Air-gapped, zero-CDN interactive dashboard renderer (`flowscope scan --format html`, `flowscope report`).
  - Live search, severity filtering, interactive taint flow traces, and MITRE taxonomy matrices.
- **BBS / 80s Retro ASCII Banner**:
  - Embedded ASCII logo in CLI `--help` and interactive startup with `--no-banner` suppression flag and `FLOWSCOPE_NO_BANNER` env var support.

---

## [v0.3.4] - 2026-09-08

### Added
- **Precision Engine Wave 4**:
  - Entrypoint-aware parameter sourcing: suppressed standalone parameter taint on private helper functions (`_foo()`), reducing benchmark false positives by 93.5%.
  - Physical sink finding deduplication across multi-path traces.
  - Fine-grained sink specialization distinguishing file reads (`CWE-022`) from file writes (`CWE-434`).
  - Contextualized HTML markup return sinks (`CWE-079`) and `response.write()` method sinks.
  - Multi-variable guard invalidation along guarded control-flow branches.

---

## [v0.3.3] - 2026-09-08

### Added
- **Precision Engine Wave 3**:
  - Field-sensitive and key-sensitive dictionary subscript tracking (`data["vuln_key"]` vs `data["safe_key"]`).
  - Context-sensitive function summary specialization for literal boolean configuration flags.
  - CI baseline suppression mode (`flowscope scan --baseline <sarif_file>`).
  - Inline comment suppressions (`# flowscope: ignore[CWE-089]`, `# noqa: CWE-078`, `# nosec`).

---

## [v0.3.2] - 2026-09-07

### Added
- Declarative framework contract schema v1 tooling (`flowscope model validate`, `flowscope model list`).
- Custom model pack loading via `--models-dir` and `--model`.

---

## [v0.3.1] - 2026-09-06

### Added
- **Precision Engine Wave 1 & 2**:
  - Strongly-typed scalar neutralization (`int`, `float`, `bool`, `uuid.UUID`).
  - SARIF sink result deduplication and multi-path aggregation into nested `codeFlows`.
  - Branch predicate and assertion recognition (`assert x.isalnum()`, `if not path.startswith(...)`).
  - Django class hierarchy and mixin resolution (MRO) for security mixins.

---

## [v0.3.0] - 2026-09-05

### Added
- **Developer Tooling & CI Integration (Phase 9)**:
  - Native pre-commit hook configuration (`.pre-commit-hooks.yaml`).
  - GitHub Action workflow (`action.yml`, `.github/workflows/flowscope-scan.yml`).
  - Scaffolding CLI (`flowscope init`).
  - Interactive auto-remediation CLI (`flowscope fix`).
  - Strict CI mode exit codes (`--fail-on-findings` / `--strict`).

---

## [v0.2.0] - 2026-09-04

### Added
- Interprocedural cross-file and cross-module taint propagation engine.
- Function summary caching and call-graph composition.
- Cross-service HTTP taint analysis using OpenAPI contract parsing.

---

## [v0.1.0] - 2026-09-03

### Added
- Initial release of Flowscope.
- Single-function AST lowering and static taint tracking for Python.
- Declarative source, sink, and sanitizer rule engine.
- Deterministic SARIF v2.1.0 serialization and export.

---
status: IN PROGRESS — ready for commit review
next: Review `git status -s` and authorize committing Phases 11–12, then resolve pre-`v0.5.0` caveats (Phase 6 latency, Phase 7 `n=6`, Phase 10 `@3e4e66f` rescore) or cut `v0.5.0` and start `LANG-01` (Java)
---

# Handoff — Phases 11 & 12 landed, ready for commit authorization — 2026-12-04

**Status:** IN PROGRESS — ready for commit review

## Done (with evidence)

- Reverted the 27 accidental format-only Rust diffs from Phase 11 via `git checkout -- ...` after verifying `rustfmt(HEAD) == WT` on all 27 files.
- Phase 11 (`LLM-01..03`, `LLM-06`, `MODEL-06`) and Phase 12 (`LLM-04`, `LLM-05`) are both implemented on `master` at HEAD `55fde01` and are **not committed**.
- `flowscope scan` does not call the LLM layer and omits `properties` (`None`) on `SarifResult` so scan SARIF output is unchanged.
- `flowscope llm detect` evaluates authorization-family CWEs (`862`, `863`, `306`, `287`, `269`, `352`, `276`) using `remediation::context` slicing (`extract_function_slice`, `detect_language`), omitting file paths from prompts and caching under `semantic-v1`.
  - Measured on `eval/llm_phase12.py` (`ollama`/`qwen2.5-coder:7b`, neutral filenames, `# GOLD:` comments stripped): `9/14` (`0.6429`) Python gold detection rate (`CWE-269` `2/2`, `CWE-276` `2/2`, `CWE-862` `2/2`, `CWE-287` `1/2`, `CWE-306` `1/2`, `CWE-352` `1/2`, `CWE-863` `0/2`), precision `0.2571` (`FP = 26`), file-level `TN = 4/11` (`MCC = -0.2584`), 100% cache replay.
- `flowscope llm triage` annotates SARIF under `properties["flowscope.llmTriage"]` (`verdict`, `rationale`, `model`, `promptVersion`, `cacheKey`, `fromCache`) using `extract_sarif_result_slice` without ever deleting findings.
  - Measured on the Phase 7 real-CVE feasibility set (`n=6`, `sample_size_too_small_for_headline: true`, `ollama`/`qwen2.5-coder:7b`): baseline precision `0.1667` / recall `0.3333` / MCC `-0.5000` vs triaged scoring view precision `0.1818` (`+0.0151` gain) / recall `0.3333` (`0.0000` loss) / MCC `-0.4848` (`+0.0152`), 100% annotate-only and cache replay verified.
- Evidence: `docs/LLM.md`, `.planning/phases/12-llm-semantic-detectors-fp-triage/12-SUMMARY.md`, `.planning/phases/12-llm-semantic-detectors-fp-triage/12-EVAL-REPORT.json`.
- Verification gates passed:
  - `CARGO_TARGET_DIR=/datanapps/cargo-target/flowscope cargo clippy --all-targets -- -D warnings` → 0 warnings
  - `CARGO_TARGET_DIR=/datanapps/cargo-target/flowscope cargo test` → 230 lib tests + all integration/contract suites passed
  - `pytest -q eval/tests` → 123 passed
  - `bash scripts/check_planning_sync.sh` → passed
  - `python3 eval/harness.py check-claims --root .` → 0 violations

## Do not redo

- Do not close Phase 6 (sub-25ms budget still unproven) or Phase 7 (real-CVE set is still `n=6`).
- Do not rescore the bench. Published numbers stay the Phase 9 all-params baseline.
- Do not change the MCC true-negative formula.
- Planning text must keep `v0.4.4–v0.4.6` shipped and `v0.5.0` in progress.
- Put the cargo target on disk, not in `/tmp`. Do not run `cargo fmt --all`.

## Working tree

`git status` is dirty with clean Phase 11 + Phase 12 files (`src/llm/`, `src/cli/llm.rs`, `src/cli/args.rs`, `src/cli/mod.rs`, `src/lib.rs`, `src/remediation/`, `src/rules/loader.rs`, `src/sarif/`, `eval/llm_phase12.py`, `eval/tests/test_llm_phase12.py`, `tests/contract/test_benchmark_scoring_gate.rs`, `.planning/`, `docs/`, `README.md`, `editors/cursor-vscode/README.md`).

## Next

1. Review `git status -s` and `git diff --stat`.
2. When authorized by the user, commit Phases 11 and 12 (optionally in two logical commits: Phase 11 substrate + Phase 12 semantic/triage) and sync remotes (`./scripts/sync_repo.sh`).
3. Decide whether to resolve Phase 6 (sub-25ms latency re-proof), Phase 7 (`n=6` real-CVE expansion), and Phase 10 (`bsommers/synth@3e4e66f` bench rescore) caveats before tagging `v0.5.0`, or cut `v0.5.0` and start `LANG-01` (Java).

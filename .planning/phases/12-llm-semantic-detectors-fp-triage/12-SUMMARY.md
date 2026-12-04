# Phase 12 — LLM Semantic Detectors & FP Triage

**Status:** Complete (measured against local Ollama `qwen2.5-coder:7b` on 2026-12-03; `v0.5.0` milestone implementation complete; not committed).

## What Changed

1. **Reusable `context.rs` Slicing (`src/remediation/context.rs`)**:
   - Exported `detect_language`, `slice_code_around`, `extract_function_slice`, and `extract_sarif_result_slice`.
2. **Optional SARIF Result Properties (`src/sarif/model.rs`, `src/sarif/serialize.rs`)**:
   - Added `properties: Option<serde_json::Map<String, serde_json::Value>>` (`skip_serializing_if = "Option::is_none"`) to `SarifResult`.
   - `flowscope scan` sets `properties: None`, leaving `flowscope scan` SARIF bytes unchanged when the LLM layer is off.
3. **Semantic Authorization-Family Detectors (`src/llm/semantic.rs`, `LLM-04`)**:
   - `flowscope llm detect <paths>` covers `CWE-862`, `CWE-863`, `CWE-306`, `CWE-287`, `CWE-269`, `CWE-352`, and `CWE-276` using `extract_function_slice` from `context.rs`.
   - Prompt omits file paths/names and caches under `(kind="semantic", slice, model, "semantic-v1")`.
   - Emits SARIF v2.1.0 with `properties["flowscope.llmSemantic"]` (`detector`, `rationale`, `model`, `promptVersion`, `cacheKey`, `fromCache`).
4. **Annotate-Only FP Triage Pass (`src/llm/triage.rs`, `LLM-05`)**:
   - `flowscope llm triage --sarif <file> --source-root <dir>` preserves every SARIF result verbatim (never deletes or filters findings) and annotates `properties["flowscope.llmTriage"]` with `verdict`, `rationale`, `model`, `promptVersion`, `cacheKey`, and `fromCache`.
   - Uses `extract_sarif_result_slice` (±15 lines) plus SARIF `codeFlows` steps, cached under `(kind="triage", finding, context, model, "triage-v1")`.
5. **Evaluation Harness (`eval/llm_phase12.py`, `eval/tests/test_llm_phase12.py`)**:
   - Evaluates `LLM-04` on the 14 Python gold findings (and 11 paired `negative_*.py` controls) with anti-leakage staging (neutral filenames `case_01.py`..`case_25.py`, `# GOLD:...` lines replaced with `#` preserving exact line numbers) and flow-aware scoring via `flowscope compare --score-flow-aware`.
   - Evaluates `LLM-05` on the Phase 7 real-CVE feasibility benchmark (`n=6`, 12 baseline alerts across Python, JS, TS, Go).

## Measured Results (`ollama` / `qwen2.5-coder:7b`)

Evidence artifact: [`12-EVAL-REPORT.json`](12-EVAL-REPORT.json).

### LLM-04: Python Authorization-Family Semantic Detection (14 gold findings, 11 negative files)

| Metric | Value | Notes |
| :--- | :--- | :--- |
| Gold Findings (`TP / Total`) | `9 / 14` (`0.6429`) | CWE-269 `2/2`, CWE-276 `2/2`, CWE-862 `2/2`, CWE-287 `1/2`, CWE-306 `1/2`, CWE-352 `1/2`, CWE-863 `0/2` |
| Precision / Recall / F1 | `0.2571` / `0.6429` / `0.3673` | `FP = 26` (7B model over-reports overlapping auth CWEs and 8 alerts across 7 of 11 negative files) |
| True Negatives (file-level) | `4 / 11` | `MCC = -0.2584` |
| Replay from Cache | `true` | Second pass served 100% from cache |

### LLM-05: Annotate-Only FP Triage on Real-CVE Feasibility Set (`n = 6`, not a headline)

| View | TP | FP | FN | TN | Precision | Recall | F1 | MCC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Baseline (`flowscope scan --source-mode all-params`) | 2 | 10 | 4 | 2 | `0.1667` | `0.3333` | `0.2222` | `-0.5000` |
| Triaged Scoring View (excluding `false_positive`) | 2 | 9 | 4 | 2 | `0.1818` | `0.3333` | `0.2353` | `-0.4848` |
| **Delta** | — | `-1` | `0` | — | **`+0.0151`** | **`0.0000` loss** | **`+0.0131`** | **`+0.0152`** |

- Annotate-only invariant verified (`12/12` alerts preserved in SARIF with `verdict`, `model`, `promptVersion`, `cacheKey`, `fromCache`).
- Replay from cache verified (`replay_all_from_cache: true`).
- `sample_size_too_small_for_headline: true` (Phase 7 `n=6` feasibility sample; `qwen2.5-coder:7b` marked 11 alerts `true_positive` and 1 Go CWE-022 alert `false_positive`).

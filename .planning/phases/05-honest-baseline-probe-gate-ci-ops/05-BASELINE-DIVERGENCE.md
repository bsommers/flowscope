# Phase 5 Baseline Divergence Report

- **Date:** 2026-11-19
- **Flowscope HEAD:** `dc47346` (`v0.4.6` release build)
- **Synth Corpus Pin (`tests/fixtures/SYNTH_COMMIT`):** `9e90d89a9080c36d5ceff6dafc197b6c34453a2c`

## 1. Probe Suite (60 Handler Probes)

The agent-reported figures in `docs/NEXT_MILESTONE_INPUT_PLAN.md` (§3, §6) are **agent-reported and unverified**. The original scratch probe files referenced at `/tmp/claude-1000/-home-bill-src-flowscope/c2b607cb-4f8f-46f4-87ab-e4adfed5e492/scratchpad` still exist on this machine, while the Phase 5 probe suite under `tests/fixtures/probes/` was authored fresh from the `FRONT-02..05` construct list (D-02).

| Language | Agent-Reported (Unverified) | Reproduced (`tests/fixtures/probes/baseline.json`) | Delta |
| --- | :---: | :---: | :---: |
| Python | 9/24 | 5/24 | -4 |
| JavaScript | 7/20 | 5/20 | -2 |
| Go | 9/16 | 6/16 | -3 |
| **Total** | **25/60** | **16/60** | **-9** |

## 2. Per-Language Synth Rescoring

Comparison of agent-reported figures in `docs/NEXT_MILESTONE_INPUT_PLAN.md` §1 against the reproduced `eval/results/bench-summary.json`:

| Language | Agent-Reported P | Reproduced P | Delta P | Agent-Reported R | Reproduced R | Delta R | Agent-Reported 9-Taint | Reproduced 9-Taint | Delta 9-Taint |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Python | 69.8% | 69.77% | -0.03 pp | 60.0% | 60.00% | 0.00 pp | 29/34 | 29/34 | 0 |
| Go | 48.4% | 46.67% | -1.73 pp | 26.3% | 24.56% | -1.74 pp | 14/34 | 13/34 | -1 |
| JavaScript | 65.6% | 63.33% | -2.27 pp | 42.0% | 38.00% | -4.00 pp | 19/34 | 17/34 | -2 |
| TypeScript | 62.5% | 60.00% | -2.50 pp | 40.0% | 36.00% | -4.00 pp | 20/34 | 18/34 | -2 |

## 3. Probable Causes

- **Probe suite (25/60 vs 16/60) — evidenced:** The two probe sets are independently authored files (D-02) rather than identical source files, and the D-05 detection rule in `tests/contract/probe_gate.rs` and `eval/probes.py` strictly requires `CWE-078` in the probe file with `>= 2` `codeFlows` steps.
- **Python synth rescoring (identical) — evidenced:** Direct execution of `tests/fixtures/synth/tools/evaluate_scanner.py --auto-tn` on Python reproduces `TP=30, FP=13, FN=20, Precision=0.6977, Recall=0.6000`, matching `eval/results/bench-summary.json` and `flowscope compare --verify-recall` exactly.
- **Go/JS/TS synth rescoring (-1 to -2 TP, -1.7 to -4.0 pp) — unconfirmed:** Likely reflects differences between the earlier v0.4.6 checkout/build or scoring flags used during the agent-reported pass and the current `HEAD` binary with `FLOWSCOPE_RULES_DIR` mapped per `compare.rs` (`typescript` -> `rules/javascript`); exact historical cause is unconfirmed and does not block Phase 5 (D-07).

## 4. Decision

Per D-07, the **reproduced counts** in `tests/fixtures/probes/baseline.json` (`16/60`: Python `5/24`, JavaScript `5/20`, Go `6/16`) and `eval/results/bench-summary.json` (pooled precision `60.9%`, recall `39.13%`) are the authoritative gate baseline and published figures. Lower numbers than previously reported are accepted.

## 5. Re-derivation Commands

```bash
bash scripts/reproduce_baseline.sh
python3 eval/harness.py probes --check
python3 eval/harness.py bench-summary --check
```

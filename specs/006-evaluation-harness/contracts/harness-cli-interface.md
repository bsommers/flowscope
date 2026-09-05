# Contract: Evaluation Harness CLI Interface

The harness (`eval/`, ADR 0004) is invoked as its own command-line program, independent of and
never invoked by `flowscope` itself. It treats the `flowscope` binary purely as an external
program, exactly as any other SARIF-consuming tool would.

## Command

```text
flowscope-eval run
  --flowscope-bin <path>       # path to a built flowscope binary (the caller runs
                                #   `cargo build --release` themselves — no build step here)
  --dataset <path>              # local, pre-obtained dataset file (research.md #2)
  --dataset-format <cvefixes|diversevul|primevul>
  --dataset-version <label>     # opaque caller-supplied version label (FR-008)
  [--baseline <report.json>]    # defaults to the latest report under eval/results/ for the same
                                 #   dataset-version, when one exists (research.md #8)
  [--scaling-tolerance <pct>]   # default 20 (research.md #8)
  [--out <report.json>]         # defaults to eval/results/<dataset-version>__<flowscope-version>
                                 #   __<timestamp>.json (research.md #9)
```

**Exit code**: `0` when the run completes and a report is written, regardless of what the report's
metrics say (a low recall or a flagged scaling regression is a reported *finding*, not a harness
failure). Non-zero only when the run itself could not complete — the dataset path doesn't exist,
the dataset can't be parsed in the declared format, or the flowscope binary can't be executed.

**Stdout**: a short human-readable summary (overall precision/recall/F1, safe-code false-positive
rate, whether any scaling regression was flagged, and the written report's path). The full report
is the JSON file, not stdout — mirrors flowscope's own separation of its (SARIF) output artifact
from any incidental terminal messaging.

**Determinism**: two runs with the same `--flowscope-bin`, `--dataset`, and `--dataset-version`
produce identical Evaluation Metrics (spec Acceptance Scenario 1.4). Scaling Measurements are
timing-based and therefore not expected to be byte-identical across runs, but must be
directionally stable enough that the regression check (research.md #8) doesn't flap on repeated
runs against an unchanged binary — enforced by the fixed tolerance already specified there, not by
this contract.

## Not part of this contract

Dataset acquisition (downloading/cloning CVEfixes, DiverseVul, or PrimeVul) is a prerequisite the
caller performs before invoking the harness (`quickstart.md`) — there is no `flowscope-eval fetch`
or equivalent subcommand, deliberately (research.md #2).

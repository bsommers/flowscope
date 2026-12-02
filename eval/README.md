# flowscope Evaluation Harness

Scores a built `flowscope` binary against a held-out, real-world CVE-derived dataset (claims-guard: allow) — the primary
evaluation method constitution Principle IV and `BETTER_SCANNER.md` §6 require. See
`specs/006-evaluation-harness/` for the full spec, plan, and design contracts.

> **Note on bundled sample datasets:** The bundled `eval/data/sample_diversevul.jsonl` and
> `eval/data/sample_primevul.jsonl` files are **synthetic smoke data** (not real-world CVE
> datasets). See [`eval/data/README.md`](data/README.md) for provenance.

This is a separate Python component from flowscope's own Rust scanner core (`src/`) — see
`decisions/0004-evaluation-harness-language.md` for why. It never modifies, and has no code path
that writes to, flowscope's own detection rules (`rules/python/`) — see `research.md` #10 and
`eval/tests/test_no_rule_write_path.py`.

## Prerequisites

- A Rust release build of flowscope: `cargo build --release` from the repository root.
- Python 3, standard library only — no third-party dependencies to install.
- A local, already-obtained copy of a real-world dataset (or the bundled synthetic smoke samples for plumbing checks). **This harness never downloads a dataset
  itself.** CVEfixes is the preferred primary source (see `specs/006-evaluation-harness/
  research.md` #2 for why); DiverseVul and PrimeVul are supported supplements. Obtain one, note
  which version/release you have — that label is required on every run (`--dataset-version`).

## Quick Start: One-Command Benchmark Runner

To run a reproducible benchmark evaluation on demand:

```bash
# Run against the built-in curated DiverseVul sample dataset
./scripts/run_benchmark.sh

# Or run against a custom dataset / PrimeVul sample
./scripts/run_benchmark.sh eval/data/sample_primevul.jsonl primevul primevul-sample-v1
```

## Real-CVE sample (`TRUTH-01`..`TRUTH-05`)

`eval/data/real_cve/` holds six pinned vulnerable/fixed files with licence and commit SHA. Score them with the shared matcher:

```bash
python3 eval/real_cve.py --flowscope-bin target/release/flowscope --repo-root . --out /tmp/real-cve.json
```

The checked-in result on this feasibility sample is pooled precision 0.2857, recall 0.3333, MCC −0.1627. That sample is too small for a headline number. `eval/data/real_cve/fetch.py` is the only network step; scoring itself stays offline.

## Direct CLI Usage

```bash
python3 eval/harness.py run \
  --flowscope-bin target/release/flowscope \
  --dataset eval/data/sample_diversevul.jsonl \
  --dataset-format diversevul \
  --dataset-version "diversevul-sample-v1" \
  --out eval/results/my-report.json
```

Full CLI contract: `specs/006-evaluation-harness/contracts/harness-cli-interface.md`.

## Statistical Power & Stability (Issue #15)

```bash
# Per-CWE power matrix: Wilson 95% CIs, recall MDE, required n for a ±0.15 margin
python3 eval/harness.py power --report eval/results/<report>.json [--format json] [--fail-on-underpowered]

# Coefficient-of-variation stability over repeated measurements
python3 eval/harness.py stability --csv eval/benchmark_data.csv [--cv-threshold 5.0] [--fail-on-unstable]
```

Implementation: `eval/power.py`. Flag reference: `docs/CLI_REFERENCE.md` §13.

## Phase 5 Gate & Benchmark Subcommands

CI runs the `--check` forms of these commands:

```bash
# Frontend taint-fidelity probe gate (FRONT-01)
python3 eval/harness.py probes --check
python3 eval/harness.py probes --update-baseline

# Deterministic synth-corpus summary (requires pinned private bsommers/synth)
python3 eval/harness.py bench-summary --check

# Marker-block doc renderer & drift guard
python3 eval/harness.py bench-render --write
python3 eval/harness.py bench-render --check

# Unqualified-claim guard across docs/ and CHECKPOINT.md
python3 eval/harness.py check-claims
```

## Running the harness's own tests

```bash
cd eval && python3 -m pytest
```

Every test uses a small, synthetic, hand-written fixture — never a real dataset download
(`specs/006-evaluation-harness/research.md` #10), so the suite runs with no external dependency.

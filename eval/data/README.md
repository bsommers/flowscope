# Sample Evaluation Datasets (Synthetic Smoke Data)

The JSONL files in this directory (`sample_diversevul.jsonl` and `sample_primevul.jsonl`)
are **synthetic smoke data**, not real-world CVE datasets.

## Provenance & Composition

- **720 records per file**: template-generated synthetic Python functions
  (360 vulnerable + 360 safe across 9 covered CWEs, 40 vulnerable + 40 safe per CWE).
- Earlier `100% precision` / `100% recall` results measured against these files reflect
  template-matching on synthetic smoke fixtures and carry **no real-world meaning**.
- The filenames and `eval/tests/test_power.py` slice-power tests are intentionally kept
  unchanged so existing harness plumbing tests continue to pass.

## Where Real Datasets Come From

Real-world CVE-derived ground-truth datasets (e.g., CVEfixes, DiverseVul, PrimeVul)
are supplied externally via `--dataset` and are not bundled in this repository
(Phase 7, `TRUTH-01`).

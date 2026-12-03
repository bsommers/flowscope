# Evaluation Reports

Committed Evaluation Reports (`specs/006-evaluation-harness/contracts/evaluation-report-schema.md`)
produced by `eval/harness.py run`. Each file is a small, dataset-content-free summary of one
evaluation run — never the held-out dataset itself (research.md #9; the dataset stays external,
pinned, and never vendored — research.md #2).

## Naming convention

```text
<dataset-version>__<flowscope-build>__<timestamp>.json
```

- `dataset-version` — the `--dataset-version` label the run was invoked with (FR-008).
- `flowscope-build` — the `flowscope --version` output of the binary evaluated.
- `timestamp` — when the run finished, for disambiguating repeated runs.

## Why these are committed

A later run defaults its `--baseline` comparison to the most recent report here matching the same
`dataset-version` (research.md #8), and future roadmap phases (Phase 4, Phase 5, ...) compare their
own reports against what's already here (User Story 4) — so this directory is the durable,
zero-setup record the constitution's Development Workflow gate requires ("no phase may start while
the prior phase's held-out metrics are outstanding").

Two reports are only ever comparable when their `dataset.version` fields match — never compare
reports across different dataset versions without accounting for that difference.

Do not commit raw scanner output from any tree outside this repository. Bandit, Semgrep, and
SARIF dumps include file layouts and source snippets. Those paths are gitignored
(`eval/results/*-scan-*/`).

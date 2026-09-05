# Phase 1 Data Model: Held-Out Evaluation Harness

Entities the harness operates on. None of these extend flowscope's own IR or SARIF model
(`src/ir/`, `src/engine/model.rs`) — the harness treats flowscope purely as an external program
invoked through its existing, unmodified CLI/SARIF contract (research.md #1).

## Held-Out Dataset

A caller-provided, pinned, external, read-only source of ground-truth-labeled real-world code
(research.md #2).

| Field | Meaning |
|---|---|
| `path` | Local filesystem path the caller supplies (`--dataset`); never fetched by the harness. |
| `format` | One of `cvefixes` (SQLite), `diversevul`, `primevul` (JSON Lines) — determines which extraction path (data model below) runs. |
| `version` | Caller-supplied label (`--dataset-version`) stamped into every report derived from it (FR-008). Opaque to the harness — not verified against the file's actual content. |

## Extracted Sample

A single unit of ground truth the harness scores flowscope against, produced by ingesting the
Held-Out Dataset (research.md #3-4).

| Field | Meaning |
|---|---|
| `id` | Stable identifier derived from the source dataset row (e.g. CVEfixes' fix/commit/file identifiers), used to pair a vulnerable sample with its safe counterpart when one exists. |
| `kind` | `vulnerable` or `safe`. |
| `files` | One or more `(relative_path, content)` pairs materialized to a scratch scan directory — more than one only when a CVEfixes fix commit touched multiple Python files together (research.md #3). |
| `label` | Present only when `kind == vulnerable`: `{cwe, file, start_line, end_line}` — the CWE class and the changed-line range within `files` the fix addressed. Absent for `safe` samples (research.md #5's file-wide safe-side check needs no line range). |
| `pair_id` | The other sample's `id` when this sample came from a CVEfixes paired fix (vulnerable ↔ safe); absent for DiverseVul/PrimeVul-derived samples, which have no pairing (research.md #4). |
| `source_lines` | Total lines of code across `files`, used for scaling-bucket assignment (research.md #8). |

## Evaluation Run

One execution of the harness against one flowscope build and one Held-Out Dataset version.

| Field | Meaning |
|---|---|
| `flowscope_build` | The `flowscope --version` string of the binary under evaluation. |
| `dataset` | The Held-Out Dataset's `format` and `version`. |
| `started_at` / `finished_at` | Timestamps bounding the run. |
| `samples` | Every Extracted Sample scored in this run. |

## Sample Outcome

The per-sample classification result (FR-009), computed by comparing flowscope's findings output
for one Extracted Sample against its label, per `contracts/sample-outcome-classification.md`.

| Value | Meaning |
|---|---|
| `true_positive` | Vulnerable sample; a matching finding was reported. |
| `false_negative` | Vulnerable sample; no matching finding was reported. |
| `false_positive` | Safe sample; a same-CWE finding was reported anywhere in its file(s). |
| `true_negative` | Safe sample; no same-CWE finding was reported. |
| `parse_coverage_gap` | flowscope failed to parse the sample, or reported a coverage-gap finding for it — excluded from the four outcomes above, still counted and reported (FR-009, SC-006). |
| `cwe_not_covered` | The sample's labeled CWE has no corresponding flowscope rule file (research.md #6) — never counted as a miss. |

## Evaluation Metrics

Aggregated numbers computed from a run's Sample Outcomes, both overall and per covered CWE.

| Field | Meaning |
|---|---|
| `precision` / `recall` / `f1` | Standard definitions over `true_positive`/`false_negative`/`false_positive` counts, excluding `parse_coverage_gap` and `cwe_not_covered` samples from every denominator (FR-002). |
| `safe_code_false_positive_rate` | `false_positive / (false_positive + true_negative)` restricted to safe samples, reported distinctly from `precision` (FR-003, User Story 2). |
| `sample_outcome_counts` | Raw counts for all six Sample Outcome values, so no sample is ever silently excluded from the report (SC-006). |

## Scaling Measurement

One `(size_bucket, wall_clock_seconds, peak_memory_bytes)` data point collected while scanning a
group of Extracted Samples bucketed by `source_lines` (research.md #7-8).

| Field | Meaning |
|---|---|
| `size_bucket` | Which bucket this measurement belongs to. |
| `wall_clock_seconds` | Time to scan every sample in the bucket. |
| `peak_memory_bytes` | Peak resident memory of the flowscope subprocess(es) for the bucket. |
| `regression` | Present only when this bucket's numbers exceed the baseline report's same-bucket numbers by more than the configured tolerance (research.md #8) — `{metric: "wall_clock"\|"memory", baseline_value, current_value, tolerance}`. |

## Evaluation Report

The single structured artifact one Evaluation Run produces (`contracts/evaluation-report-schema.md`
has the exact serialized shape), combining an Evaluation Run's identity, its Evaluation Metrics
(overall and per CWE), and its Scaling Measurements — written to `eval/results/` and committed
(research.md #9).

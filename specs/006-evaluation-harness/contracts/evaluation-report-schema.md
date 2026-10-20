# Contract: Evaluation Report Schema

The structured JSON artifact one Evaluation Run produces (`data-model.md`'s Evaluation Report),
written to `eval/results/` (research.md #9) and readable by both a human and a future harness run
performing a baseline comparison (research.md #8, FR-010).

```jsonc
{
  "flowscope_build": "0.1.0",          // flowscope --version output at run time
  "dataset": {
    "format": "cvefixes",
    "version": "caller-supplied label" // FR-008 — never absent
  },
  "started_at": "2026-09-05T12:00:00Z",
  "finished_at": "2026-09-05T12:04:31Z",

  "sample_outcome_counts": {           // SC-006 — every extracted sample lands in exactly one
    "true_positive": 0,
    "false_negative": 0,
    "false_positive": 0,
    "true_negative": 0,
    "parse_coverage_gap": 0,
    "cwe_not_covered": 0
  },

  "metrics": {
    "overall": {
      "precision": 0.0,
      "recall": 0.0,
      "f1": 0.0,
      "mcc": 0.0,
      "safe_code_false_positive_rate": 0.0
    },
    "by_cwe": {
      "CWE-078": {
        "precision": 0.0,
        "recall": 0.0,
        "f1": 0.0,
        "mcc": 0.0,
        "safe_code_false_positive_rate": 0.0,
        "sample_outcome_counts": { "...": "same six keys as top-level" }
      }
      // one entry per CWE flowscope covers that had at least one sample this run
    }
  },

  "scaling": [
    {
      "size_bucket": "small",
      "wall_clock_seconds": 0.0,
      "peak_memory_bytes": 0,
      "regression": null            // or {"metric": "wall_clock", "baseline_value": 0.0,
                                     //     "current_value": 0.0, "tolerance": 0.20}
    }
  ],

  "baseline_report": null           // path/identifier of the report this run's scaling was
                                     // compared against, or null when no baseline was found
                                     // (e.g. the first-ever run for a given dataset version)
}
```

## Field notes

- `sample_outcome_counts` and `metrics.by_cwe.*.sample_outcome_counts` MUST always sum to the
  total number of Extracted Samples ingested for that scope — a report that drops a sample from
  every count is non-conformant (SC-006).
- `metrics.overall.precision/recall/f1` are computed excluding `parse_coverage_gap` and
  `cwe_not_covered` samples from their denominators (`data-model.md`); those two counts are still
  visible in `sample_outcome_counts` so nothing is silently hidden.
- Two reports are directly comparable (User Story 4) exactly when their `dataset.version` fields
  match — a difference in `dataset.version` between two reports MUST be surfaced by any tooling
  that compares them, never silently ignored (FR-008, spec Edge Cases).

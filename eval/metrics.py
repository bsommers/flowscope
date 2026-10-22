"""Precision/recall/F1 and safe-code false-positive rate (data-model.md's Evaluation Metrics).

`parse_coverage_gap` and `cwe_not_covered` samples are excluded from every denominator below
(FR-002) - they are neither a hit nor a miss, and are still visible via `sample_outcome_counts`.
"""

from __future__ import annotations

import math
from collections import defaultdict

from model import CweMetrics, EvaluationMetrics, SampleOutcome


def _rate(numerator: int, denominator: int) -> float:
    return numerator / denominator if denominator else 0.0


def compute_cwe_metrics(counts: dict) -> CweMetrics:
    tp = counts.get(SampleOutcome.TRUE_POSITIVE.value, 0)
    fn = counts.get(SampleOutcome.FALSE_NEGATIVE.value, 0)
    fp = counts.get(SampleOutcome.FALSE_POSITIVE.value, 0)
    tn = counts.get(SampleOutcome.TRUE_NEGATIVE.value, 0)

    precision = _rate(tp, tp + fp)
    recall = _rate(tp, tp + fn)
    f1 = _rate(2 * precision * recall, precision + recall) if (precision + recall) else 0.0
    safe_fp_rate = _rate(fp, fp + tn)

    mcc_denominator = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    if mcc_denominator > 0:
        raw_mcc = (tp * tn - fp * fn) / math.sqrt(mcc_denominator)
        mcc = max(-1.0, min(1.0, raw_mcc))
    else:
        mcc = 0.0

    full_counts = SampleOutcome.zero_counts()
    full_counts.update(counts)
    return CweMetrics(
        precision=precision,
        recall=recall,
        f1=f1,
        safe_code_false_positive_rate=safe_fp_rate,
        sample_outcome_counts=full_counts,
        mcc=mcc,
    )


def compute_metrics(
    outcomes: list[tuple[str, SampleOutcome]], covered_cwes: set[str]
) -> EvaluationMetrics:
    """`outcomes` is a list of (cwe, SampleOutcome) pairs, one per (sample, target-cwe) unit
    classify.py produced. `by_cwe` only ever contains covered CWEs (contracts/
    evaluation-report-schema.md) - an uncovered CWE's samples still count toward the top-level
    `sample_outcome_counts` (via `overall_counts`) but spawn no per-CWE bucket of their own."""
    overall_counts: dict = defaultdict(int)
    by_cwe_counts: dict[str, dict] = defaultdict(lambda: defaultdict(int))

    for cwe, outcome in outcomes:
        overall_counts[outcome.value] += 1
        if cwe in covered_cwes:
            by_cwe_counts[cwe][outcome.value] += 1

    overall = compute_cwe_metrics(overall_counts)
    by_cwe = {cwe: compute_cwe_metrics(counts) for cwe, counts in by_cwe_counts.items()}
    return EvaluationMetrics(overall=overall, by_cwe=by_cwe)

"""Shared entities for the evaluation harness (specs/006-evaluation-harness/data-model.md).

None of these extend flowscope's own IR or SARIF model - the harness treats flowscope purely as
an external program invoked through its existing, unmodified CLI/SARIF contract.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class SampleOutcome(str, Enum):
    """The six-way per-sample classification result (data-model.md's Sample Outcome)."""

    TRUE_POSITIVE = "true_positive"
    FALSE_NEGATIVE = "false_negative"
    FALSE_POSITIVE = "false_positive"
    TRUE_NEGATIVE = "true_negative"
    PARSE_COVERAGE_GAP = "parse_coverage_gap"
    CWE_NOT_COVERED = "cwe_not_covered"

    @classmethod
    def zero_counts(cls) -> dict[str, int]:
        """An all-zero {outcome: count} dict with every outcome present (SC-006)."""
        return {outcome.value: 0 for outcome in cls}


@dataclass(frozen=True)
class HeldOutDataset:
    """An external, pinned, read-only dataset (data-model.md's Held-Out Dataset)."""

    path: str
    format: str  # "cvefixes" | "diversevul" | "primevul"
    version: str  # opaque, caller-supplied (FR-008)


@dataclass(frozen=True)
class SampleLabel:
    """Ground truth for a vulnerable Extracted Sample: which CWE, and where."""

    cwe: str
    file: str
    start_line: int
    end_line: int


@dataclass(frozen=True)
class ExtractedSample:
    """One unit of ground truth to score flowscope against (data-model.md's Extracted Sample)."""

    id: str
    kind: str  # "vulnerable" | "safe"
    files: tuple[tuple[str, str], ...]  # (relative_path, content) pairs
    label: Optional[SampleLabel] = None  # present only when kind == "vulnerable"
    pair_id: Optional[str] = None  # links a vulnerable/safe CVEfixes pair
    source_lines: int = 0

    def __post_init__(self) -> None:
        if self.kind not in ("vulnerable", "safe"):
            raise ValueError(f"invalid ExtractedSample.kind: {self.kind!r}")
        if self.kind == "vulnerable" and self.label is None:
            raise ValueError("a vulnerable ExtractedSample requires a label")


@dataclass
class ScalingMeasurement:
    """One (size, wall-clock, memory) data point (data-model.md's Scaling Measurement)."""

    size_bucket: str
    wall_clock_seconds: float
    peak_memory_bytes: int
    regression: Optional[dict] = None  # {"metric", "baseline_value", "current_value", "tolerance"}

    def to_dict(self) -> dict:
        return {
            "size_bucket": self.size_bucket,
            "wall_clock_seconds": self.wall_clock_seconds,
            "peak_memory_bytes": self.peak_memory_bytes,
            "regression": self.regression,
        }


@dataclass
class CweMetrics:
    """Precision/recall/F1, MCC, and safe-code false-positive rate for one scope (overall or one CWE)."""

    precision: float
    recall: float
    f1: float
    safe_code_false_positive_rate: float
    sample_outcome_counts: dict = field(default_factory=SampleOutcome.zero_counts)
    mcc: float = 0.0

    def to_dict(self) -> dict:
        return {
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
            "mcc": self.mcc,
            "safe_code_false_positive_rate": self.safe_code_false_positive_rate,
            "sample_outcome_counts": dict(self.sample_outcome_counts),
        }


@dataclass
class EvaluationMetrics:
    """Aggregated numbers computed from a run's Sample Outcomes (data-model.md's Evaluation Metrics)."""

    overall: CweMetrics
    by_cwe: dict[str, CweMetrics] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "overall": self.overall.to_dict(),
            "by_cwe": {cwe: m.to_dict() for cwe, m in self.by_cwe.items()},
        }


@dataclass
class EvaluationReport:
    """The single structured artifact one Evaluation Run produces
    (contracts/evaluation-report-schema.md)."""

    flowscope_build: str
    dataset: HeldOutDataset
    started_at: str
    finished_at: str
    sample_outcome_counts: dict
    metrics: EvaluationMetrics
    scaling: list[ScalingMeasurement] = field(default_factory=list)
    baseline_report: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "flowscope_build": self.flowscope_build,
            "dataset": {"format": self.dataset.format, "version": self.dataset.version},
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "sample_outcome_counts": dict(self.sample_outcome_counts),
            "metrics": self.metrics.to_dict(),
            "scaling": [s.to_dict() for s in self.scaling],
            "baseline_report": self.baseline_report,
        }

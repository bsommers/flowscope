"""Size bucketing, wall-clock/memory measurement, and regression detection (research.md #7-8)."""

from __future__ import annotations

import os
import time

import flowscope_runner
import materialize
from model import ExtractedSample, ScalingMeasurement

DEFAULT_TOLERANCE_PCT = 20.0

# Bucket boundaries by total lines of code (an implementation detail, not fixed by research.md #8).
_BUCKETS = [
    ("small", 0, 50),
    ("medium", 50, 200),
    ("large", 200, float("inf")),
]


def bucket_for(source_lines: int) -> str:
    for name, low, high in _BUCKETS:
        if low <= source_lines < high:
            return name
    return _BUCKETS[-1][0]


def _group_by_bucket(samples: list[ExtractedSample]) -> dict[str, list[ExtractedSample]]:
    groups: dict[str, list[ExtractedSample]] = {}
    for sample in samples:
        groups.setdefault(bucket_for(sample.source_lines), []).append(sample)
    return groups


def _check_regression(
    size_bucket: str, wall_clock_seconds: float, peak_memory_bytes: int,
    baseline_data: dict | None, tolerance_pct: float,
) -> dict | None:
    if not baseline_data:
        return None
    baseline_entry = next(
        (s for s in baseline_data.get("scaling", []) if s["size_bucket"] == size_bucket), None
    )
    if baseline_entry is None:
        return None

    tolerance = tolerance_pct / 100.0
    for metric, current_value, baseline_value in (
        ("wall_clock", wall_clock_seconds, baseline_entry["wall_clock_seconds"]),
        ("memory", peak_memory_bytes, baseline_entry["peak_memory_bytes"]),
    ):
        if baseline_value > 0 and current_value > baseline_value * (1 + tolerance):
            return {
                "metric": metric,
                "baseline_value": baseline_value,
                "current_value": current_value,
                "tolerance": tolerance,
            }
    return None


def measure_scaling(
    flowscope_bin: str,
    samples: list[ExtractedSample],
    scratch_dir: str,
    tolerance_pct: float = DEFAULT_TOLERANCE_PCT,
    baseline_data: dict | None = None,
) -> list[ScalingMeasurement]:
    """Times a scan of each non-empty size bucket among `samples` and flags any bucket whose
    wall-clock or memory exceeds `baseline_data`'s same-bucket numbers by more than
    `tolerance_pct` (research.md #8)."""
    measurements: list[ScalingMeasurement] = []
    for bucket, bucket_samples in sorted(_group_by_bucket(samples).items()):
        bucket_dir = os.path.join(scratch_dir, "scaling", bucket)
        for sample in bucket_samples:
            materialize.materialize(sample, bucket_dir)

        start = time.perf_counter()
        _result, peak_memory_bytes = flowscope_runner.scan_with_rusage(flowscope_bin, bucket_dir)
        wall_clock_seconds = time.perf_counter() - start

        regression = _check_regression(
            bucket, wall_clock_seconds, peak_memory_bytes, baseline_data, tolerance_pct
        )
        measurements.append(
            ScalingMeasurement(
                size_bucket=bucket,
                wall_clock_seconds=wall_clock_seconds,
                peak_memory_bytes=peak_memory_bytes,
                regression=regression,
            )
        )
    return measurements

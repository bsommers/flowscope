from scaling import _check_regression, bucket_for


def test_bucket_for_boundaries():
    assert bucket_for(0) == "small"
    assert bucket_for(49) == "small"
    assert bucket_for(50) == "medium"
    assert bucket_for(199) == "medium"
    assert bucket_for(200) == "large"
    assert bucket_for(10_000) == "large"


def test_no_regression_without_a_baseline():
    assert _check_regression("small", 1.0, 1000, None, 20.0) is None


def test_no_regression_when_bucket_missing_from_baseline():
    baseline = {"scaling": [{"size_bucket": "medium", "wall_clock_seconds": 1.0, "peak_memory_bytes": 1000}]}
    assert _check_regression("small", 1.0, 1000, baseline, 20.0) is None


def test_no_regression_within_tolerance():
    baseline = {"scaling": [{"size_bucket": "small", "wall_clock_seconds": 1.0, "peak_memory_bytes": 1000}]}
    # 10% slower, tolerance is 20% -> no regression.
    assert _check_regression("small", 1.1, 1000, baseline, 20.0) is None


def test_regression_flagged_when_wall_clock_exceeds_tolerance():
    baseline = {"scaling": [{"size_bucket": "small", "wall_clock_seconds": 1.0, "peak_memory_bytes": 1000}]}
    # 50% slower, tolerance is 20% -> regression.
    result = _check_regression("small", 1.5, 1000, baseline, 20.0)
    assert result is not None
    assert result["metric"] == "wall_clock"
    assert result["baseline_value"] == 1.0
    assert result["current_value"] == 1.5


def test_regression_flagged_when_memory_exceeds_tolerance():
    baseline = {"scaling": [{"size_bucket": "small", "wall_clock_seconds": 1.0, "peak_memory_bytes": 1000}]}
    result = _check_regression("small", 1.0, 5000, baseline, 20.0)
    assert result is not None
    assert result["metric"] == "memory"

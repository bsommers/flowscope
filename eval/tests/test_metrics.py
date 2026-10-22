from metrics import compute_cwe_metrics, compute_metrics
from model import SampleOutcome

COVERED = {"CWE-078"}


def test_compute_cwe_metrics_basic_precision_recall_f1():
    counts = {
        SampleOutcome.TRUE_POSITIVE.value: 3,
        SampleOutcome.FALSE_NEGATIVE.value: 1,
        SampleOutcome.FALSE_POSITIVE.value: 1,
        SampleOutcome.TRUE_NEGATIVE.value: 5,
    }
    m = compute_cwe_metrics(counts)
    assert m.precision == 0.75  # 3 / (3 + 1)
    assert m.recall == 0.75  # 3 / (3 + 1)
    assert round(m.f1, 4) == 0.75
    assert m.safe_code_false_positive_rate == 1 / 6  # 1 / (1 + 5)
    assert round(m.mcc, 4) == round(7 / 12, 4)  # 14 / sqrt(16 * 36) = 14 / 24


def test_compute_cwe_metrics_zero_denominator_is_zero_not_error():
    m = compute_cwe_metrics({})
    assert m.precision == 0.0
    assert m.recall == 0.0
    assert m.f1 == 0.0
    assert m.mcc == 0.0
    assert m.safe_code_false_positive_rate == 0.0


def test_compute_cwe_metrics_counts_always_has_all_six_keys():
    m = compute_cwe_metrics({SampleOutcome.TRUE_POSITIVE.value: 2})
    assert set(m.sample_outcome_counts.keys()) == {o.value for o in SampleOutcome}


def test_compute_metrics_excludes_parse_gap_and_not_covered_from_denominators():
    outcomes = [
        ("CWE-078", SampleOutcome.TRUE_POSITIVE),
        ("CWE-078", SampleOutcome.PARSE_COVERAGE_GAP),
        ("CWE-999", SampleOutcome.CWE_NOT_COVERED),
    ]
    metrics = compute_metrics(outcomes, COVERED)
    # precision = TP / (TP + FP) = 1 / 1 -- the parse-gap and not-covered samples never enter it.
    assert metrics.overall.precision == 1.0
    assert metrics.overall.sample_outcome_counts[SampleOutcome.PARSE_COVERAGE_GAP.value] == 1
    assert metrics.overall.sample_outcome_counts[SampleOutcome.CWE_NOT_COVERED.value] == 1


def test_compute_metrics_by_cwe_omits_uncovered_cwes():
    outcomes = [
        ("CWE-078", SampleOutcome.TRUE_POSITIVE),
        ("CWE-999", SampleOutcome.CWE_NOT_COVERED),
    ]
    metrics = compute_metrics(outcomes, COVERED)
    assert "CWE-078" in metrics.by_cwe
    assert "CWE-999" not in metrics.by_cwe


def test_safe_code_false_positive_rate_distinct_from_precision():
    outcomes = [
        ("CWE-078", SampleOutcome.TRUE_POSITIVE),
        ("CWE-078", SampleOutcome.FALSE_POSITIVE),
        ("CWE-078", SampleOutcome.TRUE_NEGATIVE),
        ("CWE-078", SampleOutcome.TRUE_NEGATIVE),
    ]
    metrics = compute_metrics(outcomes, COVERED)
    # precision = 1 / (1 + 1) = 0.5 ; safe_fp_rate = 1 / (1 + 2) = 0.333...
    assert metrics.overall.precision == 0.5
    assert round(metrics.overall.safe_code_false_positive_rate, 4) == round(1 / 3, 4)
    assert metrics.overall.precision != metrics.overall.safe_code_false_positive_rate


def test_compute_cwe_metrics_mcc_cases():
    # Perfect classification -> MCC = 1.0
    perfect = {
        SampleOutcome.TRUE_POSITIVE.value: 10,
        SampleOutcome.TRUE_NEGATIVE.value: 10,
        SampleOutcome.FALSE_POSITIVE.value: 0,
        SampleOutcome.FALSE_NEGATIVE.value: 0,
    }
    assert compute_cwe_metrics(perfect).mcc == 1.0

    # Total misclassification -> MCC = -1.0
    inverted = {
        SampleOutcome.TRUE_POSITIVE.value: 0,
        SampleOutcome.TRUE_NEGATIVE.value: 0,
        SampleOutcome.FALSE_POSITIVE.value: 10,
        SampleOutcome.FALSE_NEGATIVE.value: 10,
    }
    assert compute_cwe_metrics(inverted).mcc == -1.0

    # Single stratum / degenerate denominator -> MCC = 0.0
    positives_only = {
        SampleOutcome.TRUE_POSITIVE.value: 10,
        SampleOutcome.FALSE_POSITIVE.value: 0,
        SampleOutcome.TRUE_NEGATIVE.value: 0,
        SampleOutcome.FALSE_NEGATIVE.value: 0,
    }
    assert compute_cwe_metrics(positives_only).mcc == 0.0

    # Random / coin-flip classification -> MCC = 0.0
    balanced_random = {
        SampleOutcome.TRUE_POSITIVE.value: 5,
        SampleOutcome.TRUE_NEGATIVE.value: 5,
        SampleOutcome.FALSE_POSITIVE.value: 5,
        SampleOutcome.FALSE_NEGATIVE.value: 5,
    }
    assert compute_cwe_metrics(balanced_random).mcc == 0.0

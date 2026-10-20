import pytest

from model import (
    CweMetrics,
    EvaluationMetrics,
    EvaluationReport,
    ExtractedSample,
    HeldOutDataset,
    SampleLabel,
    SampleOutcome,
)


def test_sample_outcome_zero_counts_has_all_six_keys():
    counts = SampleOutcome.zero_counts()
    assert set(counts.keys()) == {
        "true_positive",
        "false_negative",
        "false_positive",
        "true_negative",
        "parse_coverage_gap",
        "cwe_not_covered",
    }
    assert all(v == 0 for v in counts.values())


def test_vulnerable_sample_requires_a_label():
    with pytest.raises(ValueError):
        ExtractedSample(id="s1", kind="vulnerable", files=(("a.py", "x = 1\n"),), label=None)


def test_safe_sample_does_not_require_a_label():
    sample = ExtractedSample(id="s2", kind="safe", files=(("a.py", "x = 1\n"),))
    assert sample.label is None


def test_invalid_kind_rejected():
    with pytest.raises(ValueError):
        ExtractedSample(id="s3", kind="bogus", files=(("a.py", "x = 1\n"),))


def test_vulnerable_sample_with_label_constructs():
    label = SampleLabel(cwe="CWE-078", file="utils.py", start_line=5, end_line=5)
    sample = ExtractedSample(
        id="s4", kind="vulnerable", files=(("utils.py", "os.system(x)\n"),), label=label
    )
    assert sample.label.cwe == "CWE-078"


def test_evaluation_report_to_dict_shape():
    dataset = HeldOutDataset(path="/tmp/x.db", format="cvefixes", version="v1")
    overall = CweMetrics(precision=1.0, recall=1.0, f1=1.0, safe_code_false_positive_rate=0.0)
    report = EvaluationReport(
        flowscope_build="0.1.0",
        dataset=dataset,
        started_at="2026-09-05T00:00:00Z",
        finished_at="2026-09-05T00:00:01Z",
        sample_outcome_counts=SampleOutcome.zero_counts(),
        metrics=EvaluationMetrics(overall=overall),
    )
    d = report.to_dict()
    assert d["dataset"] == {"format": "cvefixes", "version": "v1"}
    assert d["metrics"]["overall"]["precision"] == 1.0
    assert d["metrics"]["overall"]["mcc"] == 0.0
    assert d["baseline_report"] is None
    assert d["scaling"] == []

from classify import classify
from flowscope_runner import CodeFlowStep, Finding, Notification, ScanResult
from model import ExtractedSample, SampleLabel, SampleOutcome

COVERED = {"CWE-078", "CWE-089"}


def _finding(rule_id, uri, start_line, sink_uri=None, sink_line=None):
    sink_uri = sink_uri or uri
    sink_line = sink_line if sink_line is not None else start_line
    return Finding(
        rule_id=rule_id,
        uri=uri,
        start_line=start_line,
        code_flow_steps=(
            CodeFlowStep(uri=sink_uri, start_line=sink_line, message=f"sink: {rule_id} sink"),
        ),
    )


def _vulnerable_sample(cwe="CWE-078", file="utils.py", line=5):
    return ExtractedSample(
        id="v1",
        kind="vulnerable",
        files=((file, "os.system(x)\n"),),
        label=SampleLabel(cwe=cwe, file=file, start_line=line, end_line=line),
    )


def _safe_sample(file="utils.py"):
    return ExtractedSample(id="s1", kind="safe", files=((file, "shlex.quote(x)\n"),))


def test_true_positive_exact_line_match():
    sample = _vulnerable_sample(line=5)
    scan = ScanResult(findings=(_finding("CWE-078", "utils.py", 5),), notifications=())
    assert classify(sample, scan, COVERED) == SampleOutcome.TRUE_POSITIVE


def test_true_positive_within_tolerance():
    sample = _vulnerable_sample(line=5)
    scan = ScanResult(findings=(_finding("CWE-078", "utils.py", 5, sink_line=7),), notifications=())
    assert classify(sample, scan, COVERED) == SampleOutcome.TRUE_POSITIVE


def test_false_negative_outside_tolerance():
    sample = _vulnerable_sample(line=5)
    scan = ScanResult(findings=(_finding("CWE-078", "utils.py", 5, sink_line=20),), notifications=())
    assert classify(sample, scan, COVERED) == SampleOutcome.FALSE_NEGATIVE


def test_false_negative_no_finding():
    sample = _vulnerable_sample()
    scan = ScanResult(findings=(), notifications=())
    assert classify(sample, scan, COVERED) == SampleOutcome.FALSE_NEGATIVE


def test_false_negative_wrong_cwe_does_not_match():
    sample = _vulnerable_sample(cwe="CWE-078", line=5)
    scan = ScanResult(findings=(_finding("CWE-089", "utils.py", 5),), notifications=())
    assert classify(sample, scan, COVERED) == SampleOutcome.FALSE_NEGATIVE


def test_cwe_not_covered():
    sample = _vulnerable_sample(cwe="CWE-999", line=5)
    scan = ScanResult(findings=(), notifications=())
    assert classify(sample, scan, COVERED) == SampleOutcome.CWE_NOT_COVERED


def test_parse_coverage_gap_takes_precedence():
    sample = _vulnerable_sample(file="utils.py", line=5)
    scan = ScanResult(
        findings=(_finding("CWE-078", "utils.py", 5),),
        notifications=(Notification(descriptor_id=None, message="parse error", uri="utils.py"),),
    )
    assert classify(sample, scan, COVERED) == SampleOutcome.PARSE_COVERAGE_GAP


def test_safe_sample_true_negative():
    sample = _safe_sample()
    scan = ScanResult(findings=(), notifications=())
    assert classify(sample, scan, COVERED, safe_target_cwe="CWE-078") == SampleOutcome.TRUE_NEGATIVE


def test_safe_sample_false_positive_anywhere_in_file_no_line_restriction():
    sample = _safe_sample(file="utils.py")
    # A same-CWE finding far from any particular line still counts - no line-range restriction
    # on the safe side (contracts/sample-outcome-classification.md).
    scan = ScanResult(findings=(_finding("CWE-078", "utils.py", 999),), notifications=())
    assert classify(sample, scan, COVERED, safe_target_cwe="CWE-078") == SampleOutcome.FALSE_POSITIVE


def test_safe_sample_requires_target_cwe():
    sample = _safe_sample()
    scan = ScanResult(findings=(), notifications=())
    try:
        classify(sample, scan, COVERED)
        assert False, "expected ValueError"
    except ValueError:
        pass

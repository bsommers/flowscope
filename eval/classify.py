"""Sample-outcome classification (contracts/sample-outcome-classification.md).

classify() judges one ExtractedSample against one specific CWE of interest: for a vulnerable
sample that's always its own label.cwe; for a safe sample, the caller supplies it (the CWE of its
paired vulnerable sample, per research.md #4's CVEfixes pairing - unpaired safe samples, not yet
produced by any implemented ingestion path, would need one classify() call per covered CWE).
"""

from __future__ import annotations

from model import ExtractedSample, SampleOutcome
from flowscope_runner import ScanResult

_LINE_TOLERANCE = 3


def classify(
    sample: ExtractedSample,
    scan_result: ScanResult,
    covered_cwes: set[str],
    safe_target_cwe: str | None = None,
) -> SampleOutcome:
    if sample.kind == "vulnerable":
        cwe = sample.label.cwe
    else:
        if safe_target_cwe is None:
            raise ValueError("safe_target_cwe is required to classify a safe sample")
        cwe = safe_target_cwe

    # Coverage precondition (research.md #6).
    if cwe not in covered_cwes:
        return SampleOutcome.CWE_NOT_COVERED

    # Parse/coverage-gap precondition.
    file_paths = tuple(relative_path for relative_path, _ in sample.files)
    if scan_result.has_parse_or_coverage_gap_for(file_paths):
        return SampleOutcome.PARSE_COVERAGE_GAP

    if sample.kind == "vulnerable":
        return _classify_vulnerable(sample, cwe, scan_result)
    return _classify_safe(file_paths, cwe, scan_result)


def _classify_vulnerable(sample: ExtractedSample, cwe: str, scan_result: ScanResult) -> SampleOutcome:
    label = sample.label
    low = label.start_line - _LINE_TOLERANCE
    high = label.end_line + _LINE_TOLERANCE
    for finding in scan_result.findings:
        if finding.rule_id != cwe:
            continue
        sink = finding.sink_step
        if sink is None:
            continue
        if not sink.uri.endswith(label.file):
            continue
        if low <= sink.start_line <= high:
            return SampleOutcome.TRUE_POSITIVE
    return SampleOutcome.FALSE_NEGATIVE


def _classify_safe(file_paths: tuple[str, ...], cwe: str, scan_result: ScanResult) -> SampleOutcome:
    for finding in scan_result.findings:
        if finding.rule_id != cwe:
            continue
        uris = [finding.uri] + [step.uri for step in finding.code_flow_steps]
        if any(uri.endswith(fp) for uri in uris for fp in file_paths):
            return SampleOutcome.FALSE_POSITIVE
    return SampleOutcome.TRUE_NEGATIVE

import os

import pytest

import flowscope_runner

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FLOWSCOPE_BIN = os.path.join(REPO_ROOT, "target", "release", "flowscope")
FIXTURE_DIR = os.path.join(REPO_ROOT, "tests", "fixtures", "crossfile", "from_import")

pytestmark = pytest.mark.skipif(
    not os.path.isfile(FLOWSCOPE_BIN),
    reason="requires `cargo build --release` to have produced target/release/flowscope",
)


def test_scan_parses_a_known_cross_file_finding():
    # flowscope reports one finding per function whose own analysis reaches a sink - both the
    # cross-file finding rooted at entry() and run_ping()'s own direct finding are expected here.
    result = flowscope_runner.scan(FLOWSCOPE_BIN, FIXTURE_DIR)
    cross_file = [
        f for f in result.findings
        if (f.source_step and f.source_step.uri.endswith("entry.py")) or f.uri.endswith("entry.py")
    ]
    assert len(cross_file) == 1
    finding = cross_file[0]
    assert finding.rule_id == "CWE-078"
    sink = finding.sink_step
    assert sink is not None
    assert sink.message.startswith("sink:")
    assert sink.uri.endswith("utils.py")
    assert sink.start_line == 5


def test_flowscope_version_returns_a_nonempty_string():
    version = flowscope_runner.flowscope_version(FLOWSCOPE_BIN)
    assert version


def test_scan_works_regardless_of_the_caller_process_cwd(tmp_path):
    # research.md #11: flowscope's own default rule-loading path is relative to the *subprocess's*
    # CWD, not the binary's location - flowscope_runner.scan must pin FLOWSCOPE_RULES_DIR
    # explicitly rather than depending on whatever directory happens to be current when it's
    # called. Regression test: run from a CWD that has no rules/python/ of its own at all.
    original_cwd = os.getcwd()
    os.chdir(str(tmp_path))
    try:
        result = flowscope_runner.scan(FLOWSCOPE_BIN, FIXTURE_DIR)
    finally:
        os.chdir(original_cwd)
    assert len(result.findings) > 0, "scan should still find rules/python/ regardless of CWD"

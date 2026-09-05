"""User Story 4: the harness works unmodified against any flowscope build it's pointed at.

A true cross-roadmap-phase check (build from an earlier commit vs. HEAD) is what
quickstart.md's own User Story 4 section walks a human through manually - rebuilding from a
second commit inside an automated test would mean checking out another commit in the very
repository this test suite runs from, which is unsafe to automate. What this test verifies
instead, automatically: the harness makes no assumption baked in about a single, fixed
`--flowscope-bin` path or a single `flowscope_build` string - two independently-named binary
copies of the same release build produce reports with identical top-level and `metrics` key
structure, exactly the property SC-004/FR-010 require. Determinism across repeated runs of one
build (the other half of User Story 4's claim) is already covered by
test_run_integration.py::test_run_is_deterministic_across_two_identical_invocations.
"""

import json
import os
import shutil
import sqlite3

import pytest

import harness

_EVAL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(_EVAL_DIR)
FLOWSCOPE_BIN = os.path.join(REPO_ROOT, "target", "release", "flowscope")

pytestmark = pytest.mark.skipif(
    not os.path.isfile(FLOWSCOPE_BIN),
    reason="requires `cargo build --release` to have produced target/release/flowscope",
)

_SCHEMA = """
CREATE TABLE fixes (cve_id TEXT, hash TEXT);
CREATE TABLE file_change (
    file_change_id TEXT, hash TEXT, filename TEXT, code_before TEXT, code_after TEXT
);
CREATE TABLE cwe_classification (cve_id TEXT, cwe_id TEXT);
"""


def _make_synthetic_cvefixes_db(path: str) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(_SCHEMA)
    conn.execute("INSERT INTO fixes (cve_id, hash) VALUES ('CVE-2026-0001', 'abc123')")
    conn.execute(
        "INSERT INTO file_change (file_change_id, hash, filename, code_before, code_after) "
        "VALUES ('fc1', 'abc123', 'utils.py', ?, ?)",
        (
            "import os\n\ndef run(cmd):\n    os.system(cmd)\n",
            "import os\nimport shlex\n\ndef run(cmd):\n    os.system(shlex.quote(cmd))\n",
        ),
    )
    conn.execute("INSERT INTO cwe_classification (cve_id, cwe_id) VALUES ('CVE-2026-0001', 'CWE-078')")
    conn.commit()
    conn.close()


def test_two_independent_binary_paths_produce_the_same_report_shape(tmp_path):
    db_path = str(tmp_path / "cvefixes.db")
    _make_synthetic_cvefixes_db(db_path)

    build_a = str(tmp_path / "flowscope-build-a")
    build_b = str(tmp_path / "flowscope-build-b")
    shutil.copy(FLOWSCOPE_BIN, build_a)
    shutil.copy(FLOWSCOPE_BIN, build_b)
    os.chmod(build_a, 0o755)
    os.chmod(build_b, 0o755)

    reports = []
    for i, build in enumerate((build_a, build_b)):
        out_path = str(tmp_path / f"report-{i}.json")
        exit_code = harness.main(
            [
                "run",
                "--flowscope-bin",
                build,
                "--dataset",
                db_path,
                "--dataset-format",
                "cvefixes",
                "--dataset-version",
                "test-slice-1",
                "--out",
                out_path,
            ]
        )
        assert exit_code == 0
        with open(out_path) as f:
            reports.append(json.load(f))

    assert set(reports[0].keys()) == set(reports[1].keys())
    assert set(reports[0]["metrics"].keys()) == set(reports[1]["metrics"].keys())
    assert set(reports[0]["metrics"]["overall"].keys()) == set(reports[1]["metrics"]["overall"].keys())
    assert set(reports[0]["sample_outcome_counts"].keys()) == set(reports[1]["sample_outcome_counts"].keys())

import json
import os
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


def test_run_end_to_end_produces_populated_accuracy_metrics(tmp_path):
    db_path = str(tmp_path / "cvefixes.db")
    _make_synthetic_cvefixes_db(db_path)
    out_path = str(tmp_path / "report.json")

    exit_code = harness.main(
        [
            "run",
            "--flowscope-bin",
            FLOWSCOPE_BIN,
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
        report = json.load(f)

    # The vulnerable sample (os.system(cmd), no sanitizer) should be a true positive; the safe
    # sample (shlex.quote applied) should be a true negative -> perfect precision/recall here.
    assert report["metrics"]["overall"]["precision"] == 1.0
    assert report["metrics"]["overall"]["recall"] == 1.0
    assert report["metrics"]["overall"]["f1"] == 1.0
    assert report["dataset"]["version"] == "test-slice-1"
    assert report["sample_outcome_counts"]["true_positive"] == 1
    assert report["sample_outcome_counts"]["true_negative"] == 1

    # User Story 2: safe_code_false_positive_rate is its own reported field, distinct from
    # precision - present both overall and per CWE (contracts/evaluation-report-schema.md).
    assert "safe_code_false_positive_rate" in report["metrics"]["overall"]
    assert "safe_code_false_positive_rate" in report["metrics"]["by_cwe"]["CWE-078"]


def test_run_is_deterministic_across_two_identical_invocations(tmp_path):
    db_path = str(tmp_path / "cvefixes.db")
    _make_synthetic_cvefixes_db(db_path)

    reports = []
    for i in range(2):
        out_path = str(tmp_path / f"report{i}.json")
        exit_code = harness.main(
            [
                "run",
                "--flowscope-bin",
                FLOWSCOPE_BIN,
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

    assert reports[0]["metrics"] == reports[1]["metrics"]
    assert reports[0]["sample_outcome_counts"] == reports[1]["sample_outcome_counts"]

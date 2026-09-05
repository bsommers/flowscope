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


def _run_once(db_path, out_path, extra_args=()):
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
            *extra_args,
        ]
    )
    assert exit_code == 0
    with open(out_path) as f:
        return json.load(f)


def test_scaling_entries_are_populated(tmp_path):
    db_path = str(tmp_path / "cvefixes.db")
    _make_synthetic_cvefixes_db(db_path)
    report = _run_once(db_path, str(tmp_path / "report.json"))

    assert len(report["scaling"]) >= 1
    for entry in report["scaling"]:
        assert entry["wall_clock_seconds"] >= 0
        assert entry["peak_memory_bytes"] >= 0


def test_regression_is_flagged_against_an_artificially_fast_baseline(tmp_path):
    db_path = str(tmp_path / "cvefixes.db")
    _make_synthetic_cvefixes_db(db_path)

    baseline_path = str(tmp_path / "baseline.json")
    real_report = _run_once(db_path, baseline_path)
    assert len(real_report["scaling"]) >= 1

    # Rewrite the baseline as artificially fast/low-memory so the next run cannot help but exceed
    # it (quickstart.md's User Story 3 worked example) - proves the flag actually fires.
    for entry in real_report["scaling"]:
        entry["wall_clock_seconds"] = 0.0001
        entry["peak_memory_bytes"] = 1
    with open(baseline_path, "w") as f:
        json.dump(real_report, f)

    regressed_report = _run_once(
        db_path, str(tmp_path / "regressed.json"), extra_args=["--baseline", baseline_path]
    )

    assert any(entry["regression"] is not None for entry in regressed_report["scaling"])
    assert regressed_report["baseline_report"] == baseline_path

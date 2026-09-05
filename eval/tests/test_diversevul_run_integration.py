"""T038: an integration test for --dataset-format diversevul analogous to
test_run_integration.py's cvefixes coverage - end-to-end through the real flowscope binary,
using a small synthetic JSON Lines fixture (never a real DiverseVul download - research.md #10).
"""

import json
import os

import pytest

import harness

_EVAL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(_EVAL_DIR)
FLOWSCOPE_BIN = os.path.join(REPO_ROOT, "target", "release", "flowscope")

pytestmark = pytest.mark.skipif(
    not os.path.isfile(FLOWSCOPE_BIN),
    reason="requires `cargo build --release` to have produced target/release/flowscope",
)


def _write_jsonl(path, records):
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")


def test_run_end_to_end_with_diversevul_format(tmp_path):
    dataset_path = str(tmp_path / "diversevul.jsonl")
    _write_jsonl(
        dataset_path,
        [
            {
                "func": "def run(cmd):\n    os.system(cmd)\n",
                "target": 1,
                "cwe": ["CWE-078"],
            },
            {
                "func": "def run(cmd):\n    os.system(shlex.quote(cmd))\n",
                "target": 0,
                "cwe": ["CWE-078"],
            },
        ],
    )
    out_path = str(tmp_path / "report.json")

    exit_code = harness.main(
        [
            "run",
            "--flowscope-bin",
            FLOWSCOPE_BIN,
            "--dataset",
            dataset_path,
            "--dataset-format",
            "diversevul",
            "--dataset-version",
            "diversevul-test-slice-1",
            "--out",
            out_path,
        ]
    )

    assert exit_code == 0
    with open(out_path) as f:
        report = json.load(f)

    assert report["dataset"]["format"] == "diversevul"
    assert report["sample_outcome_counts"]["true_positive"] == 1
    assert report["sample_outcome_counts"]["true_negative"] == 1
    assert report["metrics"]["overall"]["recall"] == 1.0


def test_run_end_to_end_with_primevul_format(tmp_path):
    dataset_path = str(tmp_path / "primevul.jsonl")
    _write_jsonl(
        dataset_path,
        [{"func": "def run(cmd):\n    os.system(cmd)\n", "target": 1, "cwe": ["CWE-078"]}],
    )
    out_path = str(tmp_path / "report.json")

    exit_code = harness.main(
        [
            "run",
            "--flowscope-bin",
            FLOWSCOPE_BIN,
            "--dataset",
            dataset_path,
            "--dataset-format",
            "primevul",
            "--dataset-version",
            "primevul-test-slice-1",
            "--out",
            out_path,
        ]
    )

    assert exit_code == 0
    with open(out_path) as f:
        report = json.load(f)

    assert report["dataset"]["format"] == "primevul"
    assert report["sample_outcome_counts"]["true_positive"] == 1

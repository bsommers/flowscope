import json

from ingest.diversevul import ingest

COVERED = {"CWE-078"}


def _write_jsonl(path, records):
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")


def test_vulnerable_record_becomes_a_vulnerable_sample(tmp_path):
    path = str(tmp_path / "diversevul.jsonl")
    _write_jsonl(
        path,
        [{"func": "def run(cmd):\n    os.system(cmd)\n", "target": 1, "cwe": ["CWE-078"]}],
    )
    samples = ingest(path, COVERED)
    assert len(samples) == 1
    assert samples[0].kind == "vulnerable"
    assert samples[0].label.cwe == "CWE-078"


def test_safe_record_becomes_a_safe_sample(tmp_path):
    path = str(tmp_path / "diversevul.jsonl")
    _write_jsonl(
        path,
        [{"func": "def run(cmd):\n    pass\n", "target": 0, "cwe": ["CWE-078"]}],
    )
    samples = ingest(path, COVERED)
    assert len(samples) == 1
    assert samples[0].kind == "safe"
    assert samples[0].label is None


def test_record_with_uncovered_cwe_is_skipped(tmp_path):
    path = str(tmp_path / "diversevul.jsonl")
    _write_jsonl(path, [{"func": "x = 1\n", "target": 1, "cwe": ["CWE-999"]}])
    assert ingest(path, COVERED) == []


def test_record_with_no_cwe_field_is_skipped(tmp_path):
    path = str(tmp_path / "diversevul.jsonl")
    _write_jsonl(path, [{"func": "x = 1\n", "target": 0}])
    assert ingest(path, COVERED) == []


def test_blank_lines_are_ignored(tmp_path):
    path = str(tmp_path / "diversevul.jsonl")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n")
        f.write(json.dumps({"func": "os.system(x)\n", "target": 1, "cwe": "CWE-078"}) + "\n")
        f.write("\n")
    samples = ingest(path, COVERED)
    assert len(samples) == 1

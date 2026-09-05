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
    pairs = ingest(path, COVERED)
    assert len(pairs) == 1
    sample, cwe = pairs[0]
    assert sample.kind == "vulnerable"
    assert sample.label.cwe == "CWE-078"
    assert cwe == "CWE-078"


def test_safe_record_becomes_a_safe_sample(tmp_path):
    path = str(tmp_path / "diversevul.jsonl")
    _write_jsonl(
        path,
        [{"func": "def run(cmd):\n    pass\n", "target": 0, "cwe": ["CWE-078"]}],
    )
    pairs = ingest(path, COVERED)
    assert len(pairs) == 1
    sample, cwe = pairs[0]
    assert sample.kind == "safe"
    assert sample.label is None
    assert cwe == "CWE-078"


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
    pairs = ingest(path, COVERED)
    assert len(pairs) == 1

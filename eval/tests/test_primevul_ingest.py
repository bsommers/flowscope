import json

from ingest.primevul import ingest

COVERED = {"CWE-078"}


def _write_jsonl(path, records):
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")


def test_vulnerable_record_becomes_a_vulnerable_sample(tmp_path):
    path = str(tmp_path / "primevul.jsonl")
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
    path = str(tmp_path / "primevul.jsonl")
    _write_jsonl(
        path,
        [{"func": "def run(cmd):\n    pass\n", "target": 0, "cwe": ["CWE-078"]}],
    )
    pairs = ingest(path, COVERED)
    assert len(pairs) == 1
    sample, cwe = pairs[0]
    assert sample.kind == "safe"
    assert cwe == "CWE-078"


def test_record_with_uncovered_cwe_is_skipped(tmp_path):
    path = str(tmp_path / "primevul.jsonl")
    _write_jsonl(path, [{"func": "x = 1\n", "target": 1, "cwe": ["CWE-999"]}])
    assert ingest(path, COVERED) == []

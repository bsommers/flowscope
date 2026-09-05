import sqlite3

from ingest.cvefixes import ingest

_SCHEMA = """
CREATE TABLE fixes (cve_id TEXT, hash TEXT);
CREATE TABLE file_change (
    file_change_id TEXT,
    hash TEXT,
    filename TEXT,
    code_before TEXT,
    code_after TEXT
);
CREATE TABLE cwe_classification (cve_id TEXT, cwe_id TEXT);
"""


def _make_db(path, rows):
    conn = sqlite3.connect(path)
    conn.executescript(_SCHEMA)
    for row in rows:
        conn.execute("INSERT INTO fixes (cve_id, hash) VALUES (?, ?)", (row["cve_id"], row["hash"]))
        conn.execute(
            "INSERT INTO file_change (file_change_id, hash, filename, code_before, code_after) "
            "VALUES (?, ?, ?, ?, ?)",
            (row["file_change_id"], row["hash"], row["filename"], row["code_before"], row["code_after"]),
        )
        conn.execute(
            "INSERT INTO cwe_classification (cve_id, cwe_id) VALUES (?, ?)",
            (row["cve_id"], row["cwe_id"]),
        )
    conn.commit()
    conn.close()


def test_ingest_pairs_pre_and_post_fix_whole_files(tmp_path):
    db_path = str(tmp_path / "cvefixes.db")
    _make_db(
        db_path,
        [
            {
                "cve_id": "CVE-2026-0001",
                "hash": "abc123",
                "file_change_id": "fc1",
                "filename": "utils.py",
                "code_before": "import os\n\ndef run(cmd):\n    os.system(cmd)\n",
                "code_after": "import os\nimport shlex\n\ndef run(cmd):\n    os.system(shlex.quote(cmd))\n",
                "cwe_id": "CWE-078",
            }
        ],
    )

    pairs = ingest(db_path, covered_cwes={"CWE-078"})

    assert len(pairs) == 1
    vulnerable, safe = pairs[0]
    assert vulnerable.kind == "vulnerable"
    assert safe.kind == "safe"
    assert vulnerable.pair_id == safe.id
    assert safe.pair_id == vulnerable.id
    assert vulnerable.label.cwe == "CWE-078"
    assert vulnerable.label.file == "utils.py"
    assert vulnerable.files[0][1] == "import os\n\ndef run(cmd):\n    os.system(cmd)\n"
    assert safe.files[0][1].endswith("os.system(shlex.quote(cmd))\n")


def test_ingest_skips_uncovered_cwe(tmp_path):
    db_path = str(tmp_path / "cvefixes.db")
    _make_db(
        db_path,
        [
            {
                "cve_id": "CVE-2026-0002",
                "hash": "def456",
                "file_change_id": "fc2",
                "filename": "app.py",
                "code_before": "x = 1\n",
                "code_after": "x = 2\n",
                "cwe_id": "CWE-999",
            }
        ],
    )

    pairs = ingest(db_path, covered_cwes={"CWE-078"})

    assert pairs == []


def test_ingest_skips_non_python_files(tmp_path):
    db_path = str(tmp_path / "cvefixes.db")
    _make_db(
        db_path,
        [
            {
                "cve_id": "CVE-2026-0003",
                "hash": "ghi789",
                "file_change_id": "fc3",
                "filename": "app.go",
                "code_before": "x := 1\n",
                "code_after": "x := 2\n",
                "cwe_id": "CWE-078",
            }
        ],
    )

    pairs = ingest(db_path, covered_cwes={"CWE-078"})

    assert pairs == []


def test_changed_line_range_targets_the_actually_modified_line(tmp_path):
    db_path = str(tmp_path / "cvefixes.db")
    code_before = "line1\nline2\nBAD_LINE\nline4\nline5\n"
    code_after = "line1\nline2\nFIXED_LINE\nline4\nline5\n"
    _make_db(
        db_path,
        [
            {
                "cve_id": "CVE-2026-0004",
                "hash": "jkl012",
                "file_change_id": "fc4",
                "filename": "utils.py",
                "code_before": code_before,
                "code_after": code_after,
                "cwe_id": "CWE-078",
            }
        ],
    )

    pairs = ingest(db_path, covered_cwes={"CWE-078"})
    vulnerable, _safe = pairs[0]
    assert vulnerable.label.start_line == 3
    assert vulnerable.label.end_line == 3

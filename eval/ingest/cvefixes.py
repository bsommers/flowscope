"""CVEfixes SQLite ingestion (research.md #3-4).

Materializes whole pre-fix/post-fix Python file pairs as ExtractedSamples. A vulnerable sample's
changed-line label is derived directly from a text diff of the pre/post file content (via
difflib), not from CVEfixes' own diff-storage column - that format is not guaranteed stable
across dataset versions, while comparing the two full-file columns this ingestion already reads
is not.
"""

from __future__ import annotations

import difflib
import sqlite3

from model import ExtractedSample, SampleLabel

_QUERY = """
SELECT
    f.cve_id,
    fc.file_change_id,
    fc.filename,
    fc.code_before,
    fc.code_after,
    cc.cwe_id
FROM fixes f
JOIN file_change fc ON fc.hash = f.hash
JOIN cwe_classification cc ON cc.cve_id = f.cve_id
WHERE fc.filename LIKE '%.py'
  AND fc.code_before IS NOT NULL
  AND fc.code_after IS NOT NULL
"""


def _changed_line_range(code_before: str, code_after: str) -> tuple[int, int]:
    """The 1-indexed [start, end] line range in `code_before` that differs from `code_after`."""
    before_lines = code_before.splitlines()
    after_lines = code_after.splitlines()
    matcher = difflib.SequenceMatcher(a=before_lines, b=after_lines)
    spans = [(a1, a2) for tag, a1, a2, _b1, _b2 in matcher.get_opcodes() if tag != "equal"]
    if not spans:
        # code_before == code_after (shouldn't happen for a real fix, but stay well-defined).
        return (1, max(len(before_lines), 1))
    start = min(a1 for a1, _ in spans) + 1  # difflib indices are 0-based, half-open
    end = max(a2 for _, a2 in spans)  # a2 is already the exclusive end -> the inclusive last line
    return (start, max(end, start))


def ingest(dataset_path: str, covered_cwes: set[str]) -> list[tuple[ExtractedSample, ExtractedSample]]:
    """Returns a list of (vulnerable, safe) ExtractedSample pairs, one per qualifying CVEfixes
    file-change row whose classified CWE is in `covered_cwes` (research.md #6)."""
    conn = sqlite3.connect(dataset_path)
    conn.row_factory = sqlite3.Row
    pairs: list[tuple[ExtractedSample, ExtractedSample]] = []
    try:
        for row in conn.execute(_QUERY):
            cwe = row["cwe_id"]
            if cwe not in covered_cwes:
                continue
            filename = row["filename"]
            change_id = row["file_change_id"]
            code_before = row["code_before"]
            code_after = row["code_after"]
            start, end = _changed_line_range(code_before, code_after)

            vuln_id = f"cvefixes:{change_id}:vuln"
            safe_id = f"cvefixes:{change_id}:safe"
            vulnerable = ExtractedSample(
                id=vuln_id,
                kind="vulnerable",
                files=((filename, code_before),),
                label=SampleLabel(cwe=cwe, file=filename, start_line=start, end_line=end),
                pair_id=safe_id,
                source_lines=len(code_before.splitlines()),
            )
            safe = ExtractedSample(
                id=safe_id,
                kind="safe",
                files=((filename, code_after),),
                pair_id=vuln_id,
                source_lines=len(code_after.splitlines()),
            )
            pairs.append((vulnerable, safe))
    finally:
        conn.close()
    return pairs

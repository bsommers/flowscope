"""PrimeVul JSON Lines ingestion (research.md #4) - a supplemental dataset, not required for any
user story's Independent Test. Same record shape and the same scope simplification as
eval/ingest/diversevul.py (a record with no `cwe` field is skipped rather than checked against
every covered CWE) - kept as its own module, not a shared helper, since the two datasets are
independent formats that may diverge in schema over time even though today's parsing is
identical.

Wired into eval/harness.py's `run` dispatch via `_normalize_samples` - see research.md #12 for
the resolved design (tasks.md T037): `ingest` returns `(sample, target_cwe)` pairs directly, the
same shape `_normalize_samples` produces from CVEfixes' paired output.
"""

from __future__ import annotations

import json

from model import ExtractedSample, SampleLabel


def _extract_cwe(record: dict) -> str | None:
    cwe = record.get("cwe")
    if isinstance(cwe, list):
        return cwe[0] if cwe else None
    if isinstance(cwe, str) and cwe:
        return cwe
    return None


def ingest(dataset_path: str, covered_cwes: set[str]) -> list[tuple[ExtractedSample, str]]:
    """Returns a flat list of (ExtractedSample, target_cwe) pairs (no pairing between samples
    themselves - research.md #4, #12)."""
    samples: list[tuple[ExtractedSample, str]] = []
    with open(dataset_path, encoding="utf-8") as f:
        for i, line in enumerate(f):
            line = line.strip()
            if not line:
                continue
            record = json.loads(line)
            cwe = _extract_cwe(record)
            if cwe is None or cwe not in covered_cwes:
                continue
            func = record.get("func") or record.get("code") or ""
            if not func:
                continue
            lines = func.splitlines()
            sample_id = f"primevul:{i}"
            if record.get("target"):
                sample = ExtractedSample(
                    id=sample_id,
                    kind="vulnerable",
                    files=(("sample.py", func),),
                    label=SampleLabel(
                        cwe=cwe, file="sample.py", start_line=1, end_line=max(len(lines), 1)
                    ),
                    source_lines=len(lines),
                )
            else:
                sample = ExtractedSample(
                    id=sample_id,
                    kind="safe",
                    files=(("sample.py", func),),
                    source_lines=len(lines),
                )
            samples.append((sample, cwe))
    return samples

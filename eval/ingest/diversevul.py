"""DiverseVul JSON Lines ingestion (research.md #4) - a supplemental dataset, not required for
any user story's Independent Test.

Each record's own `cwe` field (when present) supplies the target CWE for both vulnerable and
safe samples; a record with no CWE field is skipped. This is a deliberate scope simplification
versus contracts/sample-outcome-classification.md's fallback for an *unpaired* safe sample
("every covered CWE is checked in turn") - doing that here would multiply this supplemental
dataset's row count ninefold in every report with no dataset-level signal backing each of those
extra checks. Revisit if DiverseVul ever becomes a primary (not supplemental) source.

NOT YET wired into eval/harness.py's `run` dispatch: CVEfixes' pre/post-fix pairing gives every
safe sample an unambiguous target CWE for free (research.md #3-4); an unpaired safe sample here
has no such pairing, and orchestrating that correctly needs `eval/harness.py`'s outcome loop to
carry an explicit per-sample target CWE, not just look up a pair - left as follow-up work.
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


def ingest(dataset_path: str, covered_cwes: set[str]) -> list[ExtractedSample]:
    """Returns a flat list of standalone ExtractedSamples (no pairing - research.md #4)."""
    samples: list[ExtractedSample] = []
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
            sample_id = f"diversevul:{i}"
            if record.get("target"):
                samples.append(
                    ExtractedSample(
                        id=sample_id,
                        kind="vulnerable",
                        files=(("sample.py", func),),
                        label=SampleLabel(
                            cwe=cwe, file="sample.py", start_line=1, end_line=max(len(lines), 1)
                        ),
                        source_lines=len(lines),
                    )
                )
            else:
                samples.append(
                    ExtractedSample(
                        id=sample_id,
                        kind="safe",
                        files=(("sample.py", func),),
                        source_lines=len(lines),
                    )
                )
    return samples

"""Writes an ExtractedSample's in-memory file content to a scratch directory flowscope can scan.

specs/006-evaluation-harness/data-model.md's Extracted Sample carries `files` as in-memory
(relative_path, content) pairs; flowscope only ever scans real files on disk, so every sample must
be materialized before it can be scanned.
"""

from __future__ import annotations

import os

from model import ExtractedSample


def materialize(sample: ExtractedSample, scratch_dir: str) -> str:
    """Writes `sample.files` under `scratch_dir/sample.id/` and returns that directory's path."""
    sample_dir = os.path.join(scratch_dir, sample.id)
    for relative_path, content in sample.files:
        if os.path.isabs(relative_path) or ".." in relative_path.split(os.sep):
            raise ValueError(f"unsafe relative path in sample {sample.id!r}: {relative_path!r}")
        full_path = os.path.join(sample_dir, relative_path)
        os.makedirs(os.path.dirname(full_path), exist_ok=True)
        with open(full_path, "w", encoding="utf-8") as f:
            f.write(content)
    return sample_dir

"""Unqualified-claim scanner for docs and planning files (BASE-02, D-13).

Standard library only (ADR 0004). Flags lines that claim 'held-out' or
'100% precision/recall' without a qualifier within the surrounding window
(2 lines before to 3 lines after): 'synthetic', 'smoke', a dated
'Correction (YYYY-MM-DD)' note, or 'claims-guard: allow'.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

CLAIM_RE = re.compile(
    r"(?:\bheld[- ]?out\b|100\s*%\s*(?:precision(?:\s*(?:-|and|/)\s*recall)?|recall))",
    re.IGNORECASE,
)

QUALIFIER_RE = re.compile(
    r"(?:\bsynthetic\b|\bsmoke\b|Correction\s*\(20\d{2}-\d{2}-\d{2}\)|claims-guard:\s*allow)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    text: str


def _target_files(root: str) -> list[str]:
    targets = [
        "README.md",
        os.path.join("eval", "README.md"),
        os.path.join(".planning", "CHECKPOINT.md"),
    ]
    docs_dir = os.path.join(root, "docs")
    if os.path.isdir(docs_dir):
        for dirpath, _dirnames, filenames in os.walk(docs_dir):
            for fname in sorted(filenames):
                if fname.endswith(".md"):
                    rel = os.path.relpath(os.path.join(dirpath, fname), root)
                    targets.append(rel)
    return sorted(set(targets))


def check_claims(root: str) -> list[Violation]:
    """Scan target markdown files under `root` and return unqualified claim violations."""
    violations: list[Violation] = []
    for rel in _target_files(root):
        full = os.path.join(root, rel)
        if not os.path.isfile(full):
            continue
        with open(full, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()

        for idx, line in enumerate(lines):
            if not CLAIM_RE.search(line):
                continue
            lo = max(0, idx - 2)
            hi = min(len(lines), idx + 4)
            window = "\n".join(lines[lo:hi])
            if QUALIFIER_RE.search(window):
                continue
            violations.append(
                Violation(
                    path=rel.replace("\\", "/"),
                    line=idx + 1,
                    text=line.strip(),
                )
            )
    return violations

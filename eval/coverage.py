"""Enumerates which CWE classes flowscope currently covers (research.md #6).

Reads rules/python/cwe-*.yaml filenames directly - the same loading convention flowscope's own
`rules::load_rules` uses - rather than hardcoding a CWE list or requiring a new flowscope CLI
flag. Read-only: never writes under rules/ (FR-011, research.md #10).
"""

from __future__ import annotations

import os
import re

_RULE_FILE_RE = re.compile(r"^cwe-(\d+)\.yaml$")


def covered_cwes(flowscope_repo: str) -> set[str]:
    """Returns e.g. {"CWE-078", "CWE-089", ...} from `<flowscope_repo>/rules/python/`."""
    rules_dir = os.path.join(flowscope_repo, "rules", "python")
    covered = set()
    for name in os.listdir(rules_dir):
        match = _RULE_FILE_RE.match(name)
        if match:
            covered.add(f"CWE-{match.group(1)}")
    return covered

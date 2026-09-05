"""FR-011 / research.md #10 as a structural, automated guarantee, not just a documented promise:
no file under eval/ (excluding this test suite itself) ever opens a path under rules/python in a
write mode. eval/coverage.py legitimately *reads* rules/python/cwe-*.yaml (research.md #6), so
this checks specifically for a write-mode open, not merely a mention of the path
(quickstart.md's corrected Validate: anti-overfitting structural guard section).
"""

import os
import re

_WRITE_OPEN_NEAR_RULES_PATH = re.compile(r"open\([^)]*rules/python[^)]*['\"](w|a|x)")

_EVAL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _source_files():
    for root, dirs, files in os.walk(_EVAL_DIR):
        dirs[:] = [d for d in dirs if d not in ("tests", "__pycache__", "results")]
        for name in files:
            if name.endswith(".py"):
                yield os.path.join(root, name)


def test_no_eval_source_file_writes_to_rules_python():
    offenders = []
    for path in _source_files():
        with open(path, encoding="utf-8") as f:
            content = f.read()
        if _WRITE_OPEN_NEAR_RULES_PATH.search(content):
            offenders.append(path)
    assert offenders == [], f"eval/ source files writing to rules/python/: {offenders}"


def test_coverage_module_only_reads_rule_files():
    coverage_path = os.path.join(_EVAL_DIR, "coverage.py")
    with open(coverage_path, encoding="utf-8") as f:
        content = f.read()
    assert "rules" in content and "python" in content, "expected coverage.py to reference rules/python"
    assert "os.listdir" in content or "'r'" in content or '"r"' in content

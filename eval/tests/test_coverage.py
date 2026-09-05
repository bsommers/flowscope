import os

import coverage


def test_covered_cwes_reads_rule_filenames(tmp_path):
    rules_dir = tmp_path / "rules" / "python"
    rules_dir.mkdir(parents=True)
    (rules_dir / "cwe-078.yaml").write_text("# stub\n")
    (rules_dir / "cwe-089.yaml").write_text("# stub\n")
    (rules_dir / "not-a-rule.txt").write_text("ignored\n")

    result = coverage.covered_cwes(str(tmp_path))

    assert result == {"CWE-078", "CWE-089"}


def test_covered_cwes_against_real_flowscope_checkout():
    eval_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    repo_root = os.path.dirname(eval_dir)
    result = coverage.covered_cwes(repo_root)
    assert "CWE-078" in result
    assert len(result) == 9

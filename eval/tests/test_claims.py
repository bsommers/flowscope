"""Hermetic tests for `eval/claims.py` and `flowscope-eval check-claims`."""

import json

import claims
import harness


def test_flags_unqualified_claims_and_handles_spellings(tmp_path):
    (tmp_path / "docs").mkdir()
    doc = tmp_path / "docs" / "sample.md"
    doc.write_text(
        "\n".join(
            [
                "Evaluated on held-out CVEs.",
                "Evaluated on held out CVEs.",
                "Evaluated on heldout CVEs.",
                "Achieves 100% precision on the suite.",
                "Achieves 100% recall on the suite.",
                "Achieves 100% precision-recall on the suite.",
                "Achieves 100% precision and recall on the suite.",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    violations = claims.check_claims(str(tmp_path))
    assert [v.line for v in violations] == [1, 2, 3, 4, 5, 6, 7]


def test_qualifier_window_two_before_three_after(tmp_path):
    (tmp_path / "docs").mkdir()
    doc = tmp_path / "docs" / "window.md"
    doc.write_text(
        "\n".join(
            [
                "Line 1: held-out claim qualified below",
                "Line 2: synthetic",
                "Line 3: spacer",
                "Line 4: Correction (2026-11-17) note",
                "Line 5: spacer",
                "Line 6: held-out claim qualified 2 above",
                "Line 7: spacer",
                "Line 8: spacer",
                "Line 9: spacer",
                "Line 10: held-out claim too far from qualifier below",
                "Line 11: spacer",
                "Line 12: spacer",
                "Line 13: spacer",
                "Line 14: synthetic (4 lines after line 10, outside window)",
                "Line 15: held-out with claims-guard: allow",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    violations = claims.check_claims(str(tmp_path))
    assert [v.line for v in violations] == [10]


def test_ignores_non_targets_and_missing_files(tmp_path):
    (tmp_path / "notes.md").write_text("Unqualified held-out claim\n", encoding="utf-8")
    assert claims.check_claims(str(tmp_path)) == []


def test_cli_exit_codes_and_json_output(tmp_path, capsys):
    readme = tmp_path / "README.md"
    readme.write_text("Unqualified held-out claim\n", encoding="utf-8")
    rc = harness.main(["check-claims", "--root", str(tmp_path), "--format", "json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["violations"]) == 1
    assert payload["violations"][0]["path"] == "README.md"

    readme.write_text("Evaluated on synthetic smoke data (not held-out).\n", encoding="utf-8")
    rc_ok = harness.main(["check-claims", "--root", str(tmp_path)])
    assert rc_ok == 0
    assert "0 violations" in capsys.readouterr().out

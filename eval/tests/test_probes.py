"""Unit and integration tests for `eval/probes.py` and `flowscope-eval probes`."""

import json
import os

import pytest

import harness
import probes


def _sarif(rule_id: str, uri: str, steps: int | None) -> dict:
    result: dict = {
        "ruleId": rule_id,
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": 10},
                }
            }
        ],
    }
    if steps is not None:
        result["codeFlows"] = [
            {
                "threadFlows": [
                    {
                        "locations": [
                            {"location": {"physicalLocation": {"region": {"startLine": i + 1}}}}
                            for i in range(steps)
                        ]
                    }
                ]
            }
        ]
    return {"runs": [{"results": [result]}]}


# --- D-05 probe_detected ---------------------------------------------------------------------


def test_probe_detected_accepts_cwe078_in_named_file_with_two_step_flow():
    sarif = _sarif("CWE-078", "tests/fixtures/probes/python/p01_control_concat.py", 2)
    assert probes.probe_detected(sarif, "p01_control_concat.py") is True


def test_probe_detected_rejects_missing_code_flows():
    sarif = _sarif("CWE-078", "p01_control_concat.py", None)
    assert probes.probe_detected(sarif, "p01_control_concat.py") is False


def test_probe_detected_rejects_single_step_flow():
    sarif = _sarif("CWE-078", "p01_control_concat.py", 1)
    assert probes.probe_detected(sarif, "p01_control_concat.py") is False


def test_probe_detected_rejects_other_cwe():
    sarif = _sarif("CWE-089", "p01_control_concat.py", 3)
    assert probes.probe_detected(sarif, "p01_control_concat.py") is False


def test_probe_detected_rejects_other_file():
    sarif = _sarif("CWE-078", "tests/fixtures/probes/python/other.py", 3)
    assert probes.probe_detected(sarif, "p01_control_concat.py") is False


# --- compare & build_baseline ----------------------------------------------------------------


def test_compare_detects_regression_stale_and_shape_mismatch():
    baseline = {
        "version": 1,
        "expected_rule": "CWE-078",
        "languages": {
            "python": {"total": 2, "detected": 2, "probes": {"a.py": True, "b.py": True}},
            "go": {"total": 1, "detected": 0, "probes": {"a.go": False}},
        },
    }
    current = {
        "python": {"total": 2, "detected": 1, "probes": {"a.py": True, "b.py": False}},
        "go": {"total": 1, "detected": 1, "probes": {"a.go": True}},
    }
    diff = probes.compare(current, baseline)
    assert len(diff["regressions"]) == 1
    assert diff["regressions"][0]["language"] == "python"
    assert diff["regressions"][0]["flipped"] == ["b.py"]
    assert diff["stale"] == ["go"]
    assert diff["shape_errors"] == []

    mismatch = probes.compare(
        {"python": {"total": 1, "detected": 1, "probes": {"a.py": True}}},
        baseline,
    )
    assert len(mismatch["shape_errors"]) == 2


def test_build_baseline_preserves_untouched_languages():
    existing = {
        "version": 1,
        "expected_rule": "CWE-078",
        "languages": {
            "go": {"total": 1, "detected": 0, "probes": {"a.go": False}},
            "python": {"total": 1, "detected": 0, "probes": {"a.py": False}},
        },
    }
    updated = probes.build_baseline(
        {"python": {"total": 1, "detected": 1, "probes": {"a.py": True}}},
        existing=existing,
    )
    assert updated["languages"]["go"] == {"total": 1, "detected": 0, "probes": {"a.go": False}}
    assert updated["languages"]["python"] == {"total": 1, "detected": 1, "probes": {"a.py": True}}


# --- CLI integration via harness.main --------------------------------------------------------


def _setup_temp_probes(tmp_path, monkeypatch, detected_map):
    probes_dir = tmp_path / "probes"
    py_dir = probes_dir / "python"
    py_dir.mkdir(parents=True, exist_ok=True)
    for name in sorted(detected_map.keys()):
        (py_dir / name).write_text("# probe\n", encoding="utf-8")

    fake_bin = tmp_path / "flowscope"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")

    def fake_scan(_bin, probe_path, repo_root=None):
        fname = os.path.basename(probe_path)
        steps = 2 if detected_map[fname] else 0
        return _sarif("CWE-078", fname, steps if steps else None)

    monkeypatch.setattr(probes, "scan_probe", fake_scan)
    return probes_dir, fake_bin


def test_cli_check_and_update_baseline_semantics(tmp_path, monkeypatch, capsys):
    probes_dir, fake_bin = _setup_temp_probes(
        tmp_path, monkeypatch, {"p01.py": True, "p02.py": False}
    )
    bl_path = probes_dir / "baseline.json"
    bl_path.write_text(
        json.dumps(
            {
                "version": 1,
                "expected_rule": "CWE-078",
                "languages": {
                    "python": {
                        "total": 2,
                        "detected": 1,
                        "probes": {"p01.py": True, "p02.py": False},
                    }
                },
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    before_bytes = bl_path.read_bytes()
    before_mtime = bl_path.stat().st_mtime_ns

    # --check at baseline passes and never touches baseline.json
    rc = harness.main(
        [
            "probes",
            "--flowscope-bin",
            str(fake_bin),
            "--probes-dir",
            str(probes_dir),
            "--baseline",
            str(bl_path),
            "--check",
        ]
    )
    assert rc == 0
    assert "probe gate: PASS" in capsys.readouterr().out
    assert bl_path.read_bytes() == before_bytes
    assert bl_path.stat().st_mtime_ns == before_mtime

    # Stale baseline (more detected than baseline) still passes with stale note
    _setup_temp_probes(tmp_path, monkeypatch, {"p01.py": True, "p02.py": True})
    rc = harness.main(
        [
            "probes",
            "--flowscope-bin",
            str(fake_bin),
            "--probes-dir",
            str(probes_dir),
            "--baseline",
            str(bl_path),
            "--check",
        ]
    )
    assert rc == 0
    assert "probe gate: PASS (baseline is stale: python)" in capsys.readouterr().out
    assert bl_path.read_bytes() == before_bytes

    # Regression (fewer detected than baseline) fails with exit 1
    _setup_temp_probes(tmp_path, monkeypatch, {"p01.py": False, "p02.py": False})
    rc = harness.main(
        [
            "probes",
            "--flowscope-bin",
            str(fake_bin),
            "--probes-dir",
            str(probes_dir),
            "--baseline",
            str(bl_path),
            "--check",
        ]
    )
    assert rc == 1
    assert "probe gate: FAIL" in capsys.readouterr().out
    assert bl_path.read_bytes() == before_bytes

    # --update-baseline writes sorted JSON
    rc = harness.main(
        [
            "probes",
            "--flowscope-bin",
            str(fake_bin),
            "--probes-dir",
            str(probes_dir),
            "--baseline",
            str(bl_path),
            "--update-baseline",
        ]
    )
    assert rc == 0
    assert "baseline written:" in capsys.readouterr().out
    updated = json.loads(bl_path.read_text(encoding="utf-8"))
    assert updated["languages"]["python"]["detected"] == 0


def test_cli_integration_against_committed_probes(capsys):
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    bin_path = os.environ.get("FLOWSCOPE_BIN") or os.path.join(
        repo_root, "target", "release", "flowscope"
    )
    if not os.path.isfile(bin_path):
        pytest.skip(f"flowscope binary not found at {bin_path}")

    rc = harness.main(["probes", "--flowscope-bin", bin_path, "--check"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "probe gate: PASS" in out

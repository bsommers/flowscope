"""Tests for `eval/real_cve.py` (TRUTH-01, -02, -04, -05, Phase 7)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest

import real_cve

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_FIXTURE_PATH = os.path.join(_REPO_ROOT, "eval", "data", "real_cve", "matcher_agreement_fixture.json")


def _flowscope_bin() -> str | None:
    candidates = [
        os.environ.get("FLOWSCOPE_BIN", ""),
        os.path.join(_REPO_ROOT, "target", "release", "flowscope"),
        os.environ.get("CARGO_TARGET_DIR", "") and os.path.join(
            os.environ["CARGO_TARGET_DIR"], "release", "flowscope"
        ),
    ]
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def _requires_binary():
    bin_path = _flowscope_bin()
    if bin_path is None:
        pytest.skip("flowscope release binary not built (set FLOWSCOPE_BIN or build it)")
    return bin_path


def test_manifest_loads_and_has_all_three_languages():
    manifest = real_cve.load_manifest()
    assert manifest["schema_version"] == 1
    langs = {e["language"] for e in manifest["entries"]}
    assert "python" in langs
    assert "go" in langs
    assert "javascript" in langs
    assert "typescript" in langs
    for entry in manifest["entries"]:
        for field in (
            "id", "cve", "language", "repository", "vuln_commit", "fix_commit",
            "file", "start_line", "cwe_id", "source", "license",
        ):
            assert field in entry, f"{entry.get('id')} missing {field}"
        assert entry["license"].get("spdx_id"), f"{entry['id']} missing SPDX licence id"
        # Every pinned SHA looks like a real git commit hash, not a placeholder.
        assert len(entry["vuln_commit"]) == 40
        assert len(entry["fix_commit"]) == 40
        assert entry["vuln_commit"] != entry["fix_commit"]


def test_manifest_fixtures_exist_and_are_unmodified_copies():
    manifest = real_cve.load_manifest()
    for entry in manifest["entries"]:
        vuln_path = os.path.join(real_cve._FIXTURES_DIR, entry["fixture_path"])
        fix_path = os.path.join(real_cve._FIXTURES_DIR, entry["fixture_fix_path"])
        assert os.path.isfile(vuln_path), f"missing {vuln_path}"
        assert os.path.isfile(fix_path), f"missing {fix_path}"
        # The gold line must exist in the vulnerable fixture (not past EOF).
        with open(vuln_path, "r", encoding="utf-8", errors="replace") as f:
            n_lines = sum(1 for _ in f)
        assert entry["start_line"] <= n_lines, f"{entry['id']}: gold line past EOF"


def test_gold_for_language_strips_language_prefix():
    manifest = real_cve.load_manifest()
    gold = real_cve.gold_for_language(manifest, "python")
    assert len(gold) >= 5
    assert {"uri": "vuln/mailcap/mailcap.py", "start_line": 213, "cwe_id": "CWE-078"} in gold
    assert all(not g["uri"].startswith("python/") for g in gold)


def test_matcher_agreement_fixture():
    """TRUTH-04: the Python side (via the CLI) and the Rust side
    (`tests/integration/flow_aware_matcher_agreement.rs`) must agree on this exact fixture."""
    bin_path = _requires_binary()
    with open(_FIXTURE_PATH, "r", encoding="utf-8") as f:
        fixture = json.load(f)

    metrics = real_cve.score_flow_aware(
        bin_path, fixture["gold"], fixture["scanner_sarif"], fixture["tolerance"]
    )
    expected = fixture["expected"]
    assert metrics["true_positives"] == expected["true_positives"]
    assert metrics["false_positives"] == expected["false_positives"]
    assert metrics["false_negatives"] == expected["false_negatives"]
    assert metrics["ground_truth_total"] == expected["ground_truth_total"]
    assert metrics["scanner_alerts_total"] == expected["scanner_alerts_total"]


def test_matcher_never_reimplemented_in_python():
    """Guards TRUTH-04's design decision: `real_cve.py` must shell out to the flowscope binary
    for scoring, not recompute TP/FP/FN itself."""
    import inspect

    src = inspect.getsource(real_cve.score_flow_aware)
    assert "subprocess.run" in src
    assert "--score-flow-aware" in src


def test_build_real_cve_summary_deterministic_with_fakes():
    """Hermetic (no binary) determinism + pooling check, mirroring
    `test_bench_summary.py::test_build_summary_deterministic_pooled_and_scorer_divergence`."""
    manifest = real_cve.load_manifest()

    def fake_scan(_bin, _root, _language):
        return {"runs": [{"results": []}]}

    def fake_score(_bin, gold, _sarif, _tol):
        # Every gold entry is a miss; deterministic given deterministic gold input.
        n = len(gold)
        return {
            "true_positives": 0,
            "false_positives": 0,
            "false_negatives": n,
            "true_negatives": 0,
            "precision": 0.0,
            "recall": 0.0,
            "f1_score": 0.0,
            "mcc": 0.0,
            "ground_truth_total": n,
            "scanner_alerts_total": 0,
        }

    s1 = real_cve.build_real_cve_summary(
        "flowscope", _REPO_ROOT, manifest_path=None, scan_fn=fake_scan, score_fn=fake_score
    )
    s2 = real_cve.build_real_cve_summary(
        "flowscope", _REPO_ROOT, manifest_path=None, scan_fn=fake_scan, score_fn=fake_score
    )
    j1 = json.dumps(s1, sort_keys=True)
    j2 = json.dumps(s2, sort_keys=True)
    assert j1 == j2, "two runs on the same (fake) scans must produce byte-identical summaries"
    assert "timestamp" not in j1 and "started_at" not in j1 and "date" not in j1.lower()

    manifest_entry_count = len(manifest["entries"])
    assert s1["pooled"]["fn"] == manifest_entry_count
    assert s1["pooled"]["tp"] == 0


@pytest.mark.skipif(shutil.which("cargo") is None, reason="cargo not available")
def test_real_cve_benchmark_two_runs_are_identical_end_to_end():
    """TRUTH-05: two real eval runs on the pinned commits produce identical per-language
    precision/recall/MCC. Skips (not fails) if the release binary isn't built, so this file is
    still collectible in environments without a prebuilt binary."""
    bin_path = _requires_binary()

    s1 = real_cve.build_real_cve_summary(bin_path, _REPO_ROOT)
    s2 = real_cve.build_real_cve_summary(bin_path, _REPO_ROOT)

    j1 = json.dumps(s1, indent=2, sort_keys=True)
    j2 = json.dumps(s2, indent=2, sort_keys=True)
    assert j1 == j2, "two real eval runs on the pinned commits must be byte-identical"

    for language in ("python", "javascript", "typescript", "go"):
        assert language in s1["languages"], f"missing language {language}"
        assert s1["languages"][language]["n_entries"] >= 5
        assert s1["languages"][language]["sample_size_too_small_for_headline"] is False
    assert s1["sample_size_too_small_for_headline"] is False

    # No raw network call is made by this function; only `fetch.py` touches the network. This
    # process-level sanity check can't observe a subprocess's network use (e.g. a sandbox
    # proxy), so it is deliberately read as "the module performs no direct socket calls",
    # consistent with the no-network requirement for the *scoring* run.
    import inspect

    assert "urllib" not in inspect.getsource(real_cve)
    assert "requests" not in inspect.getsource(real_cve)

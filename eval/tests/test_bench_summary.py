"""Hermetic tests for `eval/bench_summary.py` and `flowscope-eval bench-summary`."""

import json

import pytest

import bench_summary
import harness


def _sarif(entries: list[tuple[str, str, int]]) -> dict:
    return {
        "runs": [
            {
                "results": [
                    {
                        "ruleId": rule,
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": uri},
                                    "region": {"startLine": line},
                                }
                            }
                        ],
                    }
                    for rule, uri, line in entries
                ]
            }
        ]
    }


def test_extract_locations_sorts_and_skips_empty_uri():
    sarif = {
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "CWE-089",
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": ""}, "region": {"startLine": 5}}},
                            {"physicalLocation": {"artifactLocation": {"uri": "b.py"}, "region": {"startLine": 20}}},
                            {"physicalLocation": {"artifactLocation": {"uri": "a.py"}}},
                        ],
                    },
                    {
                        "ruleId": "CWE-078",
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 10}}},
                        ],
                    },
                ]
            }
        ]
    }
    assert bench_summary.extract_locations(sarif) == [
        ("a.py", 0, "CWE-089"),
        ("a.py", 10, "CWE-078"),
        ("b.py", 20, "CWE-089"),
    ]


def test_score_by_cwe_greedy_consume_once_and_tolerance_boundary():
    gold = _sarif([("CWE-078", "a.py", 10), ("CWE-089", "b.py", 20)])
    # Two hits near a.py:10 (only one should consume gold); b.py at 23 (diff=3 matches) vs 24 (diff=4 misses)
    scan_match = _sarif([("CWE-078", "a.py", 10), ("CWE-078", "a.py", 11), ("CWE-089", "b.py", 23)])
    res = bench_summary.score_by_cwe(gold, scan_match, tolerance=3)
    assert (res["tp"], res["fp"], res["fn"]) == (2, 1, 0)
    assert res["by_cwe"] == {
        "CWE-078": {"gold": 1, "tp": 1},
        "CWE-089": {"gold": 1, "tp": 1},
    }

    scan_miss = _sarif([("CWE-089", "b.py", 24)])
    res_miss = bench_summary.score_by_cwe(gold, scan_miss, tolerance=3)
    assert (res_miss["tp"], res_miss["fp"], res_miss["fn"]) == (0, 1, 2)


def test_build_summary_deterministic_pooled_and_scorer_divergence(tmp_path):
    (tmp_path / "tests" / "fixtures").mkdir(parents=True)
    (tmp_path / "tests" / "fixtures" / "SYNTH_COMMIT").write_text("deadbeef" * 5 + "\n", encoding="utf-8")

    gold_py = _sarif([("CWE-078", "p.py", 10), ("CWE-999", "p.py", 20)])
    scan_py = _sarif([("CWE-078", "p.py", 10)])
    gold_go = _sarif([("CWE-089", "g.go", 5)])
    scan_go = _sarif([("CWE-089", "g.go", 5)])

    def fake_compare(_bin, lang, _root, _corpus):
        if lang == "python":
            return {
                "true_positives": 1,
                "false_positives": 0,
                "false_negatives": 1,
                "true_negatives": 5,
                "precision": 1.0,
                "recall": 0.5,
                "f1_score": 0.6667,
                "mcc": 0.6455,
                "ground_truth_total": 2,
                "scanner_alerts_total": 1,
            }
        return {
            "true_positives": 1,
            "false_positives": 0,
            "false_negatives": 0,
            "true_negatives": 3,
            "precision": 1.0,
            "recall": 1.0,
            "f1_score": 1.0,
            "mcc": 1.0,
            "ground_truth_total": 1,
            "scanner_alerts_total": 1,
        }

    def fake_scan(_bin, _root, _synth, lang):
        return scan_py if lang == "python" else scan_go

    def fake_gold(lang):
        return gold_py if lang == "python" else gold_go

    s1 = bench_summary.build_summary(
        "flowscope",
        str(tmp_path),
        languages=["python", "go"],
        compare_fn=fake_compare,
        scan_fn=fake_scan,
        gold_fn=fake_gold,
        version_fn=lambda *_: "0.4.6",
    )
    s2 = bench_summary.build_summary(
        "flowscope",
        str(tmp_path),
        languages=["python", "go"],
        compare_fn=fake_compare,
        scan_fn=fake_scan,
        gold_fn=fake_gold,
        version_fn=lambda *_: "0.4.6",
    )
    j1 = json.dumps(s1, indent=2, sort_keys=True)
    j2 = json.dumps(s2, indent=2, sort_keys=True)
    assert j1 == j2
    assert "latency" not in j1
    assert s1["pooled"]["tp"] == 2
    assert s1["pooled"]["tn"] == 8
    assert s1["languages"]["python"]["taint_cwe_recall"] == {"tp": 1, "total": 1}

    # Divergence check
    with pytest.raises(bench_summary.ScorerDivergence, match="TRUTH-04"):
        bench_summary.build_summary(
            "flowscope",
            str(tmp_path),
            languages=["python"],
            compare_fn=lambda *_: {
                "true_positives": 99,
                "false_positives": 0,
                "false_negatives": 0,
                "true_negatives": 0,
                "precision": 1.0,
                "recall": 1.0,
                "f1_score": 1.0,
                "mcc": 0.0,
                "ground_truth_total": 1,
                "scanner_alerts_total": 1,
            },
            scan_fn=fake_scan,
            gold_fn=fake_gold,
            version_fn=lambda *_: "0.4.6",
        )


def test_require_synth_missing_message(tmp_path):
    (tmp_path / "tests" / "fixtures").mkdir(parents=True)
    (tmp_path / "tests" / "fixtures" / "SYNTH_COMMIT").write_text("abc123\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="synth corpus not found"):
        bench_summary.require_synth(str(tmp_path))


def test_committed_summary_taint_cwe_totals():
    import os

    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    summary_path = os.path.join(repo_root, "eval", "results", "bench-summary.json")
    with open(summary_path, "r", encoding="utf-8") as f:
        summary = json.load(f)
    for lang, entry in summary["languages"].items():
        expected_total = sum(
            entry["by_cwe"][c]["gold"] for c in bench_summary.TAINT_CWES if c in entry["by_cwe"]
        )
        assert entry["taint_cwe_recall"]["total"] == expected_total, lang


def test_cli_check_detects_modified_summary(tmp_path, monkeypatch):
    fake_bin = tmp_path / "flowscope"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    out_file = tmp_path / "bench-summary.json"
    out_file.write_text('{"schema_version": 999}\n', encoding="utf-8")

    monkeypatch.setattr(
        bench_summary,
        "build_summary",
        lambda *_args, **_kwargs: {"schema_version": 1, "languages": {}, "pooled": {}},
    )
    rc = harness.main(
        [
            "bench-summary",
            "--flowscope-bin",
            str(fake_bin),
            "--out",
            str(out_file),
            "--check",
        ]
    )
    assert rc == 1

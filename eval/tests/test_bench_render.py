"""Hermetic and repo-level tests for `eval/bench_render.py` and `flowscope-eval bench-render`."""

import os
import re

import bench_render


def _sample_summary(precision: float = 0.875) -> dict:
    return {
        "schema_version": 1,
        "flowscope_version": "0.4.6",
        "corpus": {"name": "synth", "commit": "9e90d89a9080c36d5ceff6dafc197b6c34453a2c"},
        "languages": {
            "python": {
                "tp": 30,
                "fp": 9,
                "fn": 20,
                "tn": 17,
                "precision": 0.7692,
                "recall": 0.6000,
                "f1": 0.6742,
                "mcc": 0.2409,
                "taint_cwe_recall": {"tp": 20, "total": 34},
            }
        },
        "pooled": {
            "tp": 30,
            "fp": 9,
            "fn": 20,
            "tn": 17,
            "precision": precision,
            "recall": 0.6000,
            "f1": 0.6742,
            "mcc": 0.2409,
        },
    }


def test_reading_names_the_language_where_f1_and_mcc_disagree():
    summary = _sample_summary()
    summary["languages"]["go"] = {
        "tp": 28,
        "fp": 21,
        "fn": 29,
        "tn": 18,
        "precision": 0.5714,
        "recall": 0.4912,
        "f1": 0.5283,
        "mcc": -0.0464,
        "taint_cwe_recall": {"tp": 27, "total": 34},
    }
    summary["pooled"]["mcc"] = 0.1392
    text = bench_render.render_reading(summary)
    assert "weak agreement" in text
    assert "Go" in text
    assert "no better than chance" in text
    assert "safe-file count minus unmatched alerts" in text


def test_badge_color_thresholds():
    assert bench_render.badge_color(0.85) == "brightgreen"
    assert bench_render.badge_color(0.70) == "yellow"
    assert bench_render.badge_color(0.699) == "orange"


def test_render_determinism_and_apply_blocks_preserves_surrounding():
    s = _sample_summary()
    b1 = bench_render.render_blocks(s)
    b2 = bench_render.render_blocks(s)
    assert b1 == b2

    src = "Header\n<!-- bench:begin precision-inline -->OLD<!-- bench:end precision-inline -->\nFooter\n"
    out, unknown, pair_err = bench_render.apply_blocks(src, b1)
    assert unknown == []
    assert pair_err == []
    assert out == "Header\n<!-- bench:begin precision-inline -->87.5%<!-- bench:end precision-inline -->\nFooter\n"


def test_check_docs_reports_drift_unknown_unmatched_missing_and_bad_historical(tmp_path):
    s = _sample_summary()
    (tmp_path / "docs").mkdir()
    (tmp_path / "README.md").write_text(
        "<!-- bench:begin badge-precision -->OLD<!-- bench:end badge-precision -->\n"
        "<!-- bench:begin unknown-block -->x<!-- bench:end unknown-block -->\n",
        encoding="utf-8",
    )
    (tmp_path / "docs" / "BENCHMARK_REPORT.md").write_text(
        "<!-- bench:historical:begin -->\nNo date qualifier here\n<!-- bench:historical:end -->\n"
        "<!-- bench:begin precision-inline -->\n",
        encoding="utf-8",
    )
    issues = bench_render.check_docs(str(tmp_path), s)
    joined = "\n".join(issues)
    assert "missing required blocks" in joined
    assert "unknown marker 'unknown-block'" in joined
    assert "unmatched bench:begin 'precision-inline'" in joined
    assert "historical region missing dated qualifier" in joined


def test_no_stale_precision_literals_outside_generated_regions():
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    stale_literals = [
        "87.9%",
        "0.8788",
        "0.5800",
        "0.6988",
        "+0.4079",
        "76.9%",
        "60.0%",
        "0.7692",
        "0.6000",
        "0.6742",
        "+0.2409",
    ]

    for rel in bench_render.ALLOWLIST:
        path = os.path.join(repo_root, rel)
        with open(path, "r", encoding="utf-8") as f:
            text = f.read()

        stripped = re.sub(
            r"<!--\s*bench:begin\s+[A-Za-z0-9_-]+\s*-->.*?<!--\s*bench:end\s+[A-Za-z0-9_-]+\s*-->",
            "",
            text,
            flags=re.DOTALL,
        )
        stripped = re.sub(
            r"<!--\s*bench:historical:begin\s*-->.*?<!--\s*bench:historical:end\s*-->",
            "",
            stripped,
            flags=re.DOTALL,
        )

        for lit in stale_literals:
            assert lit not in stripped, f"stale literal {lit!r} found outside generated/historical regions in {rel}"

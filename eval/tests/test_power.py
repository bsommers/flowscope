"""Statistical power, Wilson interval, MDE and stability analysis (issue #15)."""

import json
import os

import pytest

import coverage
import harness
import power


def _report(by_cwe: dict, overall: dict) -> dict:
    def wrap(counts):
        return {"sample_outcome_counts": counts}

    return {
        "flowscope_build": "flowscope 0.0.0-test",
        "dataset": {"format": "diversevul", "version": "v1"},
        "metrics": {"overall": wrap(overall), "by_cwe": {k: wrap(v) for k, v in by_cwe.items()}},
    }


# --- wilson_interval -------------------------------------------------------------------------


def test_wilson_matches_published_benchmark_precision_ci():
    # docs/BENCHMARK_REPORT.md / audit: precision 29/33 = 0.8788, 95% CI [0.727, 0.952].
    lo, hi = power.wilson_interval(29, 33)
    assert round(lo, 3) == 0.727
    assert round(hi, 3) == 0.952


def test_wilson_matches_published_benchmark_recall_ci():
    # recall 29/50 = 0.58, 95% CI [0.442, 0.706].
    lo, hi = power.wilson_interval(29, 50)
    assert round(lo, 3) == 0.442
    assert round(hi, 3) == 0.706


def test_wilson_bounds_stay_in_unit_interval_at_extremes():
    lo, hi = power.wilson_interval(0, 5)
    assert lo == 0.0 and 0.0 < hi < 1.0
    lo, hi = power.wilson_interval(5, 5)
    assert 0.0 < lo < 1.0 and hi == 1.0


def test_wilson_empty_stratum_is_uninformative_not_error():
    assert power.wilson_interval(0, 0) == (0.0, 1.0)


def test_wilson_rejects_invalid_counts():
    with pytest.raises(ValueError):
        power.wilson_interval(3, 2)
    with pytest.raises(ValueError):
        power.wilson_interval(-1, 2)


# --- mde / required_n ------------------------------------------------------------------------


def test_mde_shrinks_with_sample_size():
    assert power.minimum_detectable_effect(100, 0.5) < power.minimum_detectable_effect(10, 0.5)


def test_mde_known_value():
    # (1.959964 + 0.841621) * sqrt(0.25 / 100) = 0.140079
    assert round(power.minimum_detectable_effect(100, 0.5), 4) == 0.1401


def test_mde_degenerate_proportion_falls_back_to_worst_case_variance():
    assert power.minimum_detectable_effect(20, 1.0) == power.minimum_detectable_effect(20, 0.5)


def test_mde_undefined_for_empty_stratum():
    assert power.minimum_detectable_effect(0, 0.5) is None


def test_required_n_achieves_margin_and_is_minimal():
    n = power.required_sample_size(0.15)
    assert power.wilson_half_width(n // 2, n) <= 0.15  # worst case p = 0.5
    worst_prev = max(power.wilson_half_width(k, n - 1) for k in range(n))
    assert worst_prev > 0.15


def test_required_n_rejects_non_positive_margin():
    with pytest.raises(ValueError):
        power.required_sample_size(0.0)


# --- analyze_report --------------------------------------------------------------------------


def test_analyze_report_flags_low_n_stratum_underpowered():
    rep = _report(
        by_cwe={"CWE-022": {"true_positive": 1, "false_positive": 1}},
        overall={"true_positive": 1, "false_positive": 1},
    )
    result = power.analyze_report(rep, margin=0.15)
    cwe = next(s for s in result["strata"] if s["stratum"] == "CWE-022")
    assert cwe["n_vulnerable"] == 1
    assert cwe["n_safe"] == 1
    assert cwe["underpowered"] is True
    assert cwe["additional_vulnerable_needed"] == result["parameters"]["required_n"] - 1
    assert cwe["metrics"]["precision"]["k"] == 1
    assert cwe["metrics"]["precision"]["n"] == 2


def test_analyze_report_well_sampled_stratum_is_powered():
    big = {"true_positive": 190, "false_negative": 10, "true_negative": 195, "false_positive": 5}
    result = power.analyze_report(_report(by_cwe={"CWE-089": big}, overall=big), margin=0.15)
    assert all(not s["underpowered"] for s in result["strata"])
    assert result["summary"]["underpowered_strata"] == 0


def test_analyze_report_overall_first_then_cwes_sorted():
    rep = _report(
        by_cwe={"CWE-089": {"true_positive": 1}, "CWE-022": {"true_positive": 1}},
        overall={"true_positive": 2},
    )
    names = [s["stratum"] for s in power.analyze_report(rep)["strata"]]
    assert names == ["overall", "CWE-022", "CWE-089"]


def test_analyze_report_excludes_parse_gap_and_uncovered_from_denominators():
    counts = {"true_positive": 2, "parse_coverage_gap": 5, "cwe_not_covered": 7}
    result = power.analyze_report(_report(by_cwe={}, overall=counts))
    overall = result["strata"][0]
    assert overall["n_vulnerable"] == 2
    assert overall["excluded"] == 12


def test_analyze_report_rejects_malformed_report():
    with pytest.raises(ValueError):
        power.analyze_report({"metrics": {}})


def test_render_markdown_contains_matrix_and_flags():
    rep = _report(by_cwe={"CWE-022": {"true_positive": 1}}, overall={"true_positive": 1})
    md = power.render_power_markdown(power.analyze_report(rep))
    assert "| Stratum |" in md
    assert "CWE-022" in md
    assert "UNDERPOWERED" in md


# --- stability -------------------------------------------------------------------------------


def test_stability_computes_cv_and_flags(tmp_path):
    csv_path = tmp_path / "bench.csv"
    csv_path.write_text("A_ms,B_ms,Flat\n10,10,5\n10,30,5\n10,20,5\n", encoding="utf-8")
    result = power.analyze_stability(str(csv_path), cv_threshold_pct=5.0)
    cols = {c["column"]: c for c in result["columns"]}
    assert cols["A_ms"]["cv_pct"] == 0.0 and cols["A_ms"]["stable"] is True
    assert cols["B_ms"]["mean"] == 20.0
    assert round(cols["B_ms"]["cv_pct"], 1) == 50.0
    assert cols["B_ms"]["stable"] is False
    assert result["summary"]["unstable_columns"] == 1


def test_stability_skips_non_numeric_columns_and_handles_zero_mean(tmp_path):
    csv_path = tmp_path / "bench.csv"
    csv_path.write_text("name,z\nx,0\ny,0\n", encoding="utf-8")
    result = power.analyze_stability(str(csv_path))
    assert [c["column"] for c in result["columns"]] == ["z"]
    assert result["columns"][0]["cv_pct"] is None
    assert result["columns"][0]["stable"] is True


def test_stability_requires_two_rows(tmp_path):
    csv_path = tmp_path / "bench.csv"
    csv_path.write_text("a\n1\n", encoding="utf-8")
    with pytest.raises(ValueError):
        power.analyze_stability(str(csv_path))


# --- CLI -------------------------------------------------------------------------------------


def test_cli_power_json(tmp_path, capsys):
    rep_path = tmp_path / "r.json"
    rep_path.write_text(json.dumps(_report(by_cwe={}, overall={"true_positive": 3})), encoding="utf-8")
    assert harness.main(["power", "--report", str(rep_path), "--format", "json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["strata"][0]["stratum"] == "overall"


def test_cli_power_fail_on_underpowered(tmp_path, capsys):
    rep_path = tmp_path / "r.json"
    rep_path.write_text(json.dumps(_report(by_cwe={}, overall={"true_positive": 3})), encoding="utf-8")
    assert harness.main(["power", "--report", str(rep_path), "--fail-on-underpowered"]) == 1


def test_cli_power_missing_report_is_error(tmp_path, capsys):
    assert harness.main(["power", "--report", str(tmp_path / "nope.json")]) == 1
    assert "error:" in capsys.readouterr().err


def test_cli_power_out_file(tmp_path):
    rep_path = tmp_path / "r.json"
    rep_path.write_text(json.dumps(_report(by_cwe={}, overall={"true_positive": 3})), encoding="utf-8")
    out_path = tmp_path / "power.md"
    assert harness.main(["power", "--report", str(rep_path), "--out", str(out_path)]) == 0
    assert "| Stratum |" in out_path.read_text(encoding="utf-8")


def test_cli_stability_fail_on_unstable(tmp_path, capsys):
    csv_path = tmp_path / "bench.csv"
    csv_path.write_text("a\n1\n100\n", encoding="utf-8")
    assert harness.main(["stability", "--csv", str(csv_path), "--fail-on-unstable"]) == 1
    assert harness.main(["stability", "--csv", str(csv_path)]) == 0


# --- Issue #12: Held-out sample strata power verification -----------------------------------


def test_held_out_dataset_slices_meet_sample_size_target():
    """Issue #12: Verify held-out benchmark slices provide >= 39 test cases per covered CWE."""
    eval_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    repo_root = os.path.dirname(eval_dir)
    covered = coverage.covered_cwes(repo_root)

    for filename in ("sample_diversevul.jsonl", "sample_primevul.jsonl"):
        path = os.path.join(eval_dir, "data", filename)
        assert os.path.isfile(path), f"missing dataset slice: {path}"
        
        counts: dict[str, dict[str, int]] = {cwe: {"vulnerable": 0, "safe": 0} for cwe in covered}
        with open(path, encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                item = json.loads(line)
                cwes = item.get("cwe", [])
                if isinstance(cwes, str):
                    cwes = [cwes]
                is_vuln = bool(item.get("target"))
                for cwe in cwes:
                    if cwe in counts:
                        key = "vulnerable" if is_vuln else "safe"
                        counts[cwe][key] += 1

        for cwe in covered:
            vuln_n = counts[cwe]["vulnerable"]
            safe_n = counts[cwe]["safe"]
            assert vuln_n >= 39, (
                f"{filename} stratum {cwe} has {vuln_n} vulnerable samples, expected >= 39"
            )
            assert safe_n >= 39, (
                f"{filename} stratum {cwe} has {safe_n} safe samples, expected >= 39"
            )


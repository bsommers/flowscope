//! Contract: Phase 23, Task 6 (`docs/superpowers/specs/2026-09-11-recall-expansion-and-
//! continuous-benchmarking-design.md` §3.6) — `flowscope compare --verify-recall --threshold
//! <t>` must measure REAL precision/recall/latency by actually scanning the ground-truth synth
//! corpus (`tests/fixtures/synth/corpus/<language>/gold.sarif.json`, same fixture
//! `tests/integration/phase0_smoke.rs` already depends on) and comparing against a gold SARIF
//! file, then exit non-zero exactly when a measured dimension falls below its floor.
//!
//! Per the controlling dispatch's Ruling 1 ("benchmark honesty"): these tests assert the GATE's
//! *mechanism* is correct — that it truthfully reports whatever the real measured numbers are and
//! exits accordingly — not that today's numbers happen to clear 85%. If real recall/precision/
//! latency are below floor, the gate correctly failing is the passing behavior under test here.
#[path = "../common/mod.rs"]
mod common;

use common::run_raw_with_env;
use flowscope::report::compare::{GoldStandardMetrics, score_against_gold};

fn python_gold_result_count() -> u64 {
    let root = if std::path::Path::new("tests/fixtures/synth/corpus").is_dir() {
        "tests/fixtures/synth/corpus"
    } else {
        "tests/fixtures/corpus"
    };
    let text = std::fs::read_to_string(format!("{root}/python/gold.sarif.json"))
        .unwrap_or_else(|e| panic!("reading {root}/python/gold.sarif.json: {e}"));
    let value: serde_json::Value =
        serde_json::from_str(&text).expect("python gold.sarif.json is JSON");
    value["runs"][0]["results"]
        .as_array()
        .map(|results| results.len() as u64)
        .expect("python gold.sarif.json has runs[0].results")
}

fn gold_sarif(entries: &[(&str, &str, i64)]) -> serde_json::Value {
    let results: Vec<serde_json::Value> = entries
        .iter()
        .map(|(rule_id, uri, line)| {
            serde_json::json!({
                "ruleId": rule_id,
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri },
                        "region": { "startLine": line }
                    }
                }]
            })
        })
        .collect();
    serde_json::json!({ "runs": [{ "results": results }] })
}

// ---------------------------------------------------------------------------------------------
// Unit-level: the Rust-native gold-vs-scanner scoring algorithm (mirrors `tests/fixtures/synth/
// tools/evaluate_scanner.py`'s `evaluate_scanner()`: rule_id + uri match, line within tolerance,
// each gold finding consumed at most once).
// ---------------------------------------------------------------------------------------------

#[test]
fn score_against_gold_counts_exact_matches_as_true_positives() {
    let gold = gold_sarif(&[("CWE-078", "a.py", 10), ("CWE-089", "b.py", 20)]);
    let scanner = gold_sarif(&[("CWE-078", "a.py", 10), ("CWE-089", "b.py", 20)]);

    let metrics: GoldStandardMetrics = score_against_gold(&gold, &scanner, 3);

    assert_eq!(metrics.true_positives, 2);
    assert_eq!(metrics.false_positives, 0);
    assert_eq!(metrics.false_negatives, 0);
    assert!((metrics.precision - 1.0).abs() < 1e-9);
    assert!((metrics.recall - 1.0).abs() < 1e-9);
}

#[test]
fn score_against_gold_matches_within_line_tolerance_but_not_beyond_it() {
    let gold = gold_sarif(&[("CWE-078", "a.py", 10)]);
    let scanner_within = gold_sarif(&[("CWE-078", "a.py", 12)]); // +2, within tolerance 3
    let scanner_beyond = gold_sarif(&[("CWE-078", "a.py", 20)]); // +10, beyond tolerance 3

    let within = score_against_gold(&gold, &scanner_within, 3);
    assert_eq!(within.true_positives, 1);
    assert_eq!(within.false_positives, 0);

    let beyond = score_against_gold(&gold, &scanner_beyond, 3);
    assert_eq!(beyond.true_positives, 0);
    assert_eq!(beyond.false_positives, 1);
    assert_eq!(beyond.false_negatives, 1);
}

#[test]
fn score_against_gold_never_double_matches_one_gold_finding() {
    // Two scanner alerts both land near the one gold finding: only one may count as a TP.
    let gold = gold_sarif(&[("CWE-078", "a.py", 10)]);
    let scanner = gold_sarif(&[("CWE-078", "a.py", 10), ("CWE-078", "a.py", 11)]);

    let metrics = score_against_gold(&gold, &scanner, 3);

    assert_eq!(metrics.true_positives, 1);
    assert_eq!(metrics.false_positives, 1);
    assert_eq!(metrics.false_negatives, 0);
}

#[test]
fn score_against_gold_reports_zero_metrics_on_empty_scanner_output() {
    let gold = gold_sarif(&[("CWE-078", "a.py", 10), ("CWE-022", "b.py", 5)]);
    let scanner = gold_sarif(&[]);

    let metrics = score_against_gold(&gold, &scanner, 3);

    assert_eq!(metrics.true_positives, 0);
    assert_eq!(metrics.false_negatives, 2);
    assert_eq!(metrics.precision, 0.0);
    assert_eq!(metrics.recall, 0.0);
    assert_eq!(metrics.ground_truth_total, 2);
}

// ---------------------------------------------------------------------------------------------
// CLI-level: `flowscope compare --verify-recall` actually scanning the real synth corpus.
//
// NOTE: like `tests/integration/phase0_smoke.rs`, these tests depend on the local, gitignored
// `tests/fixtures/synth/` vendored corpus (see `.gitignore`) being present on disk — same
// established precedent, not a new dependency introduced by this file.
// ---------------------------------------------------------------------------------------------

#[test]
fn verify_recall_reports_real_measured_numbers_and_fails_the_gate_when_below_floor() {
    let outcome = run_raw_with_env(
        &[
            "compare",
            "--verify-recall",
            "--threshold",
            "0.85",
            "--language",
            "python",
            "--format",
            "json",
        ],
        &[],
    );

    let report: serde_json::Value = serde_json::from_str(&outcome.stdout).unwrap_or_else(|e| {
        panic!(
            "expected --verify-recall --format json to print a JSON report: {e}\nstdout: {}\nstderr: {}",
            outcome.stdout, outcome.stderr
        )
    });

    let ground_truth_total = report["metrics"]["ground_truth_total"]
        .as_u64()
        .expect("expected metrics.ground_truth_total");
    let expected_total = python_gold_result_count();
    assert_eq!(
        ground_truth_total, expected_total,
        "expected the on-disk python gold corpus ({expected_total} results) to be scored, got report: {report}"
    );

    let precision = report["metrics"]["precision"]
        .as_f64()
        .expect("expected metrics.precision");
    let recall = report["metrics"]["recall"]
        .as_f64()
        .expect("expected metrics.recall");
    let overall_pass = report["overall_pass"]
        .as_bool()
        .expect("expected overall_pass");
    let precision_pass = report["precision_pass"]
        .as_bool()
        .expect("expected precision_pass");
    let recall_pass = report["recall_pass"]
        .as_bool()
        .expect("expected recall_pass");

    // Ruling 1 (benchmark honesty): assert the gate's booleans are *consistent with* the
    // measured numbers, not that the numbers clear 85% — whatever the true current recall and
    // precision are, the gate must report them faithfully and gate on them correctly.
    assert_eq!(
        precision_pass,
        precision >= 0.85,
        "precision_pass must match measured precision {precision} against the 0.85 threshold"
    );
    assert_eq!(
        recall_pass,
        recall >= 0.85,
        "recall_pass must match measured recall {recall} against the 0.85 threshold"
    );
    assert_eq!(
        overall_pass,
        report["precision_pass"].as_bool().unwrap()
            && report["recall_pass"].as_bool().unwrap()
            && report["latency_pass"].as_bool().unwrap(),
        "overall_pass must be the AND of all three per-dimension checks"
    );
    // Exit code must mirror overall_pass exactly: a failing gate is a non-zero exit (CI-usable),
    // a passing gate is exit 0. Never hardcoded to always succeed.
    let expected_exit = if overall_pass { 0 } else { 1 };
    assert_eq!(
        outcome.exit_code, expected_exit,
        "exit code must mirror overall_pass ({overall_pass}); report: {report}"
    );
}

#[test]
fn verify_recall_with_a_trivial_threshold_still_gates_latency_independently() {
    // threshold 0.0 trivially clears precision/recall (both are >= 0.0 by construction), so this
    // isolates and exercises the latency dimension's own independent PASS/FAIL bookkeeping.
    let outcome = run_raw_with_env(
        &[
            "compare",
            "--verify-recall",
            "--threshold",
            "0.0",
            "--language",
            "python",
            "--format",
            "json",
        ],
        &[],
    );

    let report: serde_json::Value =
        serde_json::from_str(&outcome.stdout).expect("expected a JSON report");

    assert_eq!(report["precision_pass"].as_bool(), Some(true));
    assert_eq!(report["recall_pass"].as_bool(), Some(true));

    let latency_ms = report["latency_ms"].as_f64().expect("expected latency_ms");
    let latency_pass = report["latency_pass"]
        .as_bool()
        .expect("expected latency_pass");
    assert!(
        latency_ms > 0.0,
        "expected a real positive measured latency, got {latency_ms}"
    );
    assert_eq!(
        latency_pass,
        latency_ms < 25.0,
        "latency_pass must match the measured latency ({latency_ms} ms) against the 25ms ceiling"
    );

    let overall_pass = report["overall_pass"].as_bool().unwrap();
    assert_eq!(
        overall_pass, latency_pass,
        "with precision/recall trivially passing, overall_pass must track latency_pass alone"
    );
    let expected_exit = if overall_pass { 0 } else { 1 };
    assert_eq!(outcome.exit_code, expected_exit);
}

#[test]
fn verify_recall_on_an_unknown_language_corpus_fails_loudly_instead_of_faking_a_pass() {
    let outcome = run_raw_with_env(
        &[
            "compare",
            "--verify-recall",
            "--threshold",
            "0.85",
            "--language",
            "not-a-real-language",
        ],
        &[],
    );

    assert_ne!(
        outcome.exit_code, 0,
        "an unscoreable corpus must never exit 0 (that would be a fabricated pass)"
    );
    assert_ne!(
        outcome.exit_code, 1,
        "exit 1 is reserved for a real gate failure on real numbers; a missing corpus is a \
         distinct 'the gate could not run' error"
    );
    assert!(
        !outcome.stderr.is_empty(),
        "expected a clear error message explaining why verification could not run"
    );
}

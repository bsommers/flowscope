//! TRUTH-04 (Phase 7): `eval/` and `src/report/compare.rs` must call the *same* flow-aware
//! matching function and agree on identical inputs.
//!
//! This test and `eval/tests/test_real_cve.py::test_matcher_agreement_fixture` both load
//! `eval/data/real_cve/matcher_agreement_fixture.json` and assert the same expected
//! TP/FP/FN/TN. This Rust test calls `flowscope::report::score_flow_aware_with_negatives`
//! directly; the Python test calls `flowscope compare --score-flow-aware` (the CLI wrapper
//! around that exact function) via `eval/real_cve.py::score_flow_aware`. Neither side
//! reimplements the matching rule, so a behavior change that breaks parity fails *both* tests
//! against this one fixture, not just one of them.
#[path = "../common/mod.rs"]
mod common;

use flowscope::report::{GoldFinding, score_flow_aware_with_negatives};

fn fixture_path() -> std::path::PathBuf {
    common::repo_root().join("eval/data/real_cve/matcher_agreement_fixture.json")
}

#[test]
fn rust_side_matches_the_shared_fixtures_expected_counts() {
    let text = std::fs::read_to_string(fixture_path()).expect("read fixture");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("parse fixture JSON");

    let gold: Vec<GoldFinding> =
        serde_json::from_value(doc["gold"].clone()).expect("parse gold array");
    let tolerance = doc["tolerance"].as_i64().expect("tolerance");
    let expected = &doc["expected"];

    // negative_controls = gold.len() here (2), matching the fixture's own expected TN=1 given
    // FP=1 (2 - 1 = 1) — see the fixture's own doc comment.
    let metrics =
        score_flow_aware_with_negatives(&gold, &doc["scanner_sarif"], tolerance, gold.len());

    assert_eq!(
        metrics.true_positives as i64,
        expected["true_positives"].as_i64().unwrap()
    );
    assert_eq!(
        metrics.false_positives as i64,
        expected["false_positives"].as_i64().unwrap()
    );
    assert_eq!(
        metrics.false_negatives as i64,
        expected["false_negatives"].as_i64().unwrap()
    );
    assert_eq!(
        metrics.true_negatives as i64,
        expected["true_negatives"].as_i64().unwrap()
    );
    assert_eq!(
        metrics.ground_truth_total as i64,
        expected["ground_truth_total"].as_i64().unwrap()
    );
    assert_eq!(
        metrics.scanner_alerts_total as i64,
        expected["scanner_alerts_total"].as_i64().unwrap()
    );
}

/// Exercises the exact CLI path `eval/real_cve.py::score_flow_aware` shells out to, against the
/// same fixture, so the CLI wrapper itself (argument parsing, JSON round-trip) is covered by a
/// Rust test too, not just trusted by the Python side.
#[test]
fn cli_score_flow_aware_matches_the_shared_fixtures_expected_counts() {
    let text = std::fs::read_to_string(fixture_path()).expect("read fixture");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("parse fixture JSON");
    let expected = &doc["expected"];

    let tmp = std::env::temp_dir().join(format!(
        "flowscope-truth04-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).expect("create tmp dir");
    let gold_path = tmp.join("gold.json");
    let scan_path = tmp.join("scan.sarif.json");
    std::fs::write(&gold_path, doc["gold"].to_string()).expect("write gold");
    std::fs::write(&scan_path, doc["scanner_sarif"].to_string()).expect("write scan");

    let exe = env!("CARGO_BIN_EXE_flowscope");
    let output = std::process::Command::new(exe)
        .current_dir(common::repo_root())
        .arg("compare")
        .arg("--score-flow-aware")
        .arg("--gold")
        .arg(&gold_path)
        .arg("--scan")
        .arg(&scan_path)
        .arg("--tolerance")
        .arg(doc["tolerance"].as_i64().unwrap().to_string())
        .arg("--format")
        .arg("json")
        .arg("--no-banner")
        .output()
        .expect("run flowscope compare --score-flow-aware");
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));

    let metrics: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse CLI metrics JSON");
    assert_eq!(metrics["true_positives"], expected["true_positives"]);
    assert_eq!(metrics["false_positives"], expected["false_positives"]);
    assert_eq!(metrics["false_negatives"], expected["false_negatives"]);

    let _ = std::fs::remove_dir_all(&tmp);
}

//! Regression test: --format sarif and the unset default remain byte-identical (FR-013).
#[path = "../common/mod.rs"]
mod common;

use common::run_raw;

#[test]
fn sarif_output_unaffected_by_report_feature() {
    let explicit_sarif = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        "tests/fixtures/crossfile/from_import/",
        "--format",
        "sarif",
    ]);
    assert_eq!(explicit_sarif.exit_code, 0);

    let default_format = run_raw(&["scan", "--source-mode", "all-params", "tests/fixtures/crossfile/from_import/"]);
    assert_eq!(default_format.exit_code, 0);

    assert_eq!(
        explicit_sarif.stdout, default_format.stdout,
        "default format output must be byte-for-byte identical to --format sarif"
    );

    // Confirm it parses as valid JSON and has findings
    let v: serde_json::Value =
        serde_json::from_str(&default_format.stdout).expect("output must be valid SARIF JSON");
    assert_eq!(v["version"], "2.1.0");
    let results = v["runs"][0]["results"].as_array().expect("results array");
    assert!(!results.is_empty());
}

//! User Story 3: an out-of-range --finding selector produces a clear error, non-zero exit,
//! never a fabricated diagram (Acceptance Scenario 2, FR-010).
#[path = "../common/mod.rs"]
mod common;

use common::run_raw;

#[test]
fn diagram_unknown_selector_produces_clear_error() {
    let temp_sarif = std::env::temp_dir().join("us3_unknown_test_sarif.json");
    let _ = std::fs::remove_file(&temp_sarif);

    let scan_sarif = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        "tests/fixtures/crossfile/from_import/",
        "--format",
        "sarif",
        "--output",
        temp_sarif.to_str().unwrap(),
    ]);
    assert_eq!(scan_sarif.exit_code, 0);

    let outcome = run_raw(&[
        "diagram",
        "--input",
        temp_sarif.to_str().unwrap(),
        "--finding",
        "999",
        "--format",
        "ascii",
    ]);

    assert_ne!(outcome.exit_code, 0, "must exit with non-zero status");
    assert!(
        outcome.stderr.contains("out of range") || outcome.stderr.contains("finding index"),
        "stderr should describe the out of range error, got: {}",
        outcome.stderr
    );
    assert!(outcome.stdout.is_empty(), "stdout must be empty on error");

    let _ = std::fs::remove_file(&temp_sarif);
}

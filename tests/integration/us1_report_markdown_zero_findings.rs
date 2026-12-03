//! User Story 1: --format markdown on a fixture with zero findings produces a valid document
//! explicitly stating no findings (Acceptance Scenario 2).
#[path = "../common/mod.rs"]
mod common;

use common::run_raw;

#[test]
fn markdown_report_with_zero_findings_states_no_findings() {
    let temp_dir = std::env::temp_dir().join("flowscope_zero_findings_test");
    let _ = std::fs::create_dir_all(&temp_dir);
    let clean_file = temp_dir.join("clean.py");
    std::fs::write(&clean_file, "x = 1\n").expect("write clean.py");

    let outcome = run_raw(&["scan", "--source-mode", "all-params", temp_dir.to_str().unwrap(), "--format", "markdown"]);
    assert_eq!(outcome.exit_code, 0);
    assert!(outcome.stdout.contains("# flowscope Scan Report"));
    assert!(outcome.stdout.contains("No findings were reported."));
    assert!(
        outcome
            .stdout
            .contains("## Findings\n\nNo findings were reported.")
    );
    assert!(!outcome.stdout.contains("## Coverage Gaps"));
    assert!(!outcome.stdout.contains("## Errors"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

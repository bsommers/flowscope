//! User Story 1: --format markdown --output <path> writes to the file, nothing to stdout (Acceptance Scenario 4).
#[path = "../common/mod.rs"]
mod common;

use common::run_raw;

#[test]
fn markdown_report_output_flag_writes_file_silent_stdout() {
    let temp_file = std::env::temp_dir().join("flowscope_test_report_output.md");
    let _ = std::fs::remove_file(&temp_file);

    let outcome = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        "tests/fixtures/crossfile/from_import/",
        "--format",
        "markdown",
        "--output",
        temp_file.to_str().unwrap(),
    ]);

    assert_eq!(outcome.exit_code, 0);
    assert!(
        outcome.stdout.is_empty(),
        "stdout must be empty when --output is specified, got: {}",
        outcome.stdout
    );
    assert!(temp_file.exists(), "output file must exist");
    let contents = std::fs::read_to_string(&temp_file).expect("read report file");
    assert!(contents.contains("# flowscope Scan Report"));
    assert!(contents.contains("## Findings"));

    let _ = std::fs::remove_file(&temp_file);
}

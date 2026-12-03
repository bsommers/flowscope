//! User Story 1: --format markdown on a fixture with findings produces a Markdown document
//! with the expected CWE heading and location (Acceptance Scenario 1).
#[path = "../common/mod.rs"]
mod common;

use common::run_raw;

#[test]
fn markdown_report_with_findings_contains_cwe_and_location() {
    let outcome = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        "tests/fixtures/crossfile/from_import/",
        "--format",
        "markdown",
    ]);
    assert_eq!(outcome.exit_code, 0);
    assert!(outcome.stdout.contains("# flowscope Scan Report"));
    assert!(outcome.stdout.contains("## Findings"));
    assert!(outcome.stdout.contains("### CWE-078: OS Command Injection — `entry` (tests/fixtures/crossfile/from_import/entry.py:5)"));
    assert!(outcome.stdout.contains("**Path:**"));
    assert!(outcome.stdout.contains("```text\n"));
    assert!(outcome.stdout.contains("```mermaid\n"));
}

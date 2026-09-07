//! User Story 1: --format markdown on a fixture producing both a finding and a coverage gap
//! shows them in distinctly labeled sections (Acceptance Scenario 3).
#[path = "../common/mod.rs"]
mod common;

use common::run_raw_with_env;

#[test]
fn markdown_report_distinct_coverage_gaps() {
    let outcome = run_raw_with_env(
        &[
            "scan",
            "tests/fixtures/crossfile/from_import/",
            "--format",
            "markdown",
        ],
        &[("FLOWSCOPE_TEST_WORK_BUDGET", "1")],
    );
    assert_eq!(outcome.exit_code, 0);
    assert!(outcome.stdout.contains("## Findings"));
    assert!(outcome.stdout.contains("## Coverage Gaps"));
    assert!(outcome.stdout.contains("### Coverage Gap:"));
}

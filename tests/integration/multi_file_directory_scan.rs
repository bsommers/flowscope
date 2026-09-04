//! FR-009 / SC-005's previously-untested distinguishing case (found by /speckit-analyze, G1):
//! scanning a directory with multiple files (including one broken one) in a single invocation
//! produces one consolidated SARIF document covering every parseable file.
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};

#[test]
fn directory_scan_covers_every_parseable_file_in_one_document() {
    let dir = common::repo_root().join("tests/fixtures/edge_cases");
    let outcome = run_scan(&[&dir]);

    // one_taint_two_sinks.py, retaint_after_sanitize.py, and branch_sanitized_on_one_path.py
    // each produce at least one CWE-078 finding; syntax_error.py fails to parse.
    assert!(contains_rule(&outcome.sarif, "CWE-078"));
    assert_eq!(
        outcome.sarif["runs"].as_array().unwrap().len(),
        1,
        "one consolidated document, not one per file"
    );

    let notifications = outcome.sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    assert!(
        !notifications.is_empty(),
        "the broken fixture file's failure should still be surfaced"
    );

    assert_eq!(
        outcome.exit_code, 0,
        "the run has both successes and one failure, so it exits 0"
    );
}

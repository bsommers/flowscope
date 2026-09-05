//! FR-008 (spec.md, edge case): an import that resolves to nothing in the current scan's inputs
//! (a real stdlib import here — `os`/`shlex`, never part of the scanned file set) keeps Phase 2's
//! existing behavior unchanged. It must never become a coverage gap — routing every external
//! import through that mechanism would fire on nearly every real file.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn external_stdlib_import_is_not_a_coverage_gap() {
    let file = repo_root().join("tests/fixtures/crossfile/external_import/entry.py");
    let outcome = run_scan(&[&file]);

    let notifications = outcome.sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let gap = notifications
        .iter()
        .find(|n| n["descriptor"]["id"] == "flowscope/coverage-gap");
    assert!(
        gap.is_none(),
        "an external/stdlib import must never become a coverage gap, got: {notifications:?}"
    );

    // shlex.quote is already a recognized CWE-078 sanitizer by name, unaffected by import
    // resolution — confirms the fixture is otherwise correctly analyzed, not merely silent.
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        !results.iter().any(|r| r["ruleId"] == "CWE-078"),
        "shlex.quote sanitizes host before the sink; expected no CWE-078 finding, got: {results:?}"
    );
}

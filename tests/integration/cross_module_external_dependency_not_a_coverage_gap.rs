//! Phase 4 (specs/007-cross-module-interprocedural-taint), FR-010: an import naming a package
//! that is not part of the specified workspace (a real third-party/installed dependency) stays
//! unresolved, exactly like Phase 3's existing external-import default — no crash, no
//! coverage-gap notification, and no fabricated finding.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn import_outside_the_workspace_is_never_a_coverage_gap() {
    let dir = repo_root().join("tests/fixtures/crossmodule/external_dependency/packages/app/src");
    let outcome = run_scan(&[&dir]);

    assert_eq!(outcome.exit_code, 0);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.is_empty(),
        "requests.get is not a recognized sink pattern, expected no findings, got: {results:?}"
    );

    let notifications = &outcome.sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"];
    let has_coverage_gap = notifications
        .as_array()
        .map(|arr| {
            arr.iter()
                .any(|n| n["descriptor"]["id"] == "flowscope/coverage-gap")
        })
        .unwrap_or(false);
    assert!(
        !has_coverage_gap,
        "an import outside the workspace must never become a coverage gap, got: {notifications:?}"
    );
}

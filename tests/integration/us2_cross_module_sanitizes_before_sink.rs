//! Phase 4 (specs/007-cross-module-interprocedural-taint), User Story 2, Acceptance Scenario 1:
//! a function in one workspace package that fully sanitizes untrusted data from another package
//! before its own dangerous operation produces no finding for that call.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn cross_package_sanitizer_before_sink_suppresses_the_finding() {
    let base = repo_root().join("tests/fixtures/crossmodule/sanitized/packages");
    let app_root = base.join("app/src");
    let utils_root = base.join("utils/src");
    let outcome = run_scan(&[&app_root, &utils_root]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.iter().all(|r| r["ruleId"] != "CWE-078"),
        "expected no CWE-078 finding at all once shlex.quote sanitizes the value, got: {results:?}"
    );
}

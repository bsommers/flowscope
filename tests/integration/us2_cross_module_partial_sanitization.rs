//! Phase 4 (specs/007-cross-module-interprocedural-taint), User Story 2, Acceptance Scenario 3:
//! a cross-package callee that sanitizes one of two parameters but not the other still produces
//! a finding for the unsanitized path.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn unsanitized_parameter_still_flags_across_a_package_boundary() {
    let base = repo_root().join("tests/fixtures/crossmodule/partial_sanitization/packages");
    let app_root = base.join("app/src");
    let utils_root = base.join("utils/src");
    let outcome = run_scan(&[&app_root, &utils_root]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.iter().any(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'entry'"))
        }),
        "expected a CWE-078 finding attributed to 'entry' via the unsanitized parameter 'y', \
         got: {results:?}"
    );
}

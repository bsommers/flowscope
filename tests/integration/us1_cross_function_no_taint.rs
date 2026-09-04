//! User Story 1 (spec.md), Acceptance Scenario 3: a same-file call whose actual argument is
//! never tainted produces no cross-function finding for that call — `helper` still gets its own
//! standalone finding (Phase 1's unchanged per-function model, since its own parameter is
//! unconditionally a source when it's analyzed on its own), but `entry` must not.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn call_with_only_non_tainted_arguments_produces_no_finding_for_the_caller() {
    let file = repo_root().join("tests/fixtures/interprocedural/no_taint_passed.py");
    let outcome = run_scan(&[&file]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let attributed_to_entry = results.iter().any(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'entry'"))
    });
    assert!(
        !attributed_to_entry,
        "entry() passes only a literal to helper(); it must not get a composed finding, got: {results:?}"
    );

    let attributed_to_helper = results.iter().any(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'helper'"))
    });
    assert!(
        attributed_to_helper,
        "helper() should still get its own standalone finding (Phase 1 behavior, unaffected), got: {results:?}"
    );
}

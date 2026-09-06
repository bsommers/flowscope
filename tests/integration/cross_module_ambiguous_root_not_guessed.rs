//! Phase 4 (specs/007-cross-module-interprocedural-taint), FR-006: when the same import could
//! plausibly be satisfied by more than one workspace Package Root, resolution must not guess —
//! `entry`'s call to `helper` must not be attributed to either `root_a` or `root_b` specifically.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn ambiguous_import_across_two_roots_is_not_guessed() {
    let base = repo_root().join("tests/fixtures/crossmodule/ambiguous_root/packages");
    let app_root = base.join("app/src");
    let root_a = base.join("root_a");
    let root_b = base.join("root_b");
    let outcome = run_scan(&[&app_root, &root_a, &root_b]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let entry_finding = results.iter().find(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'entry'"))
    });
    assert!(
        entry_finding.is_none(),
        "an import matching two workspace roots must resolve unresolved, never guessed, \
         got: {results:?}"
    );

    // Each root's own `helper` is still independently analyzed and correctly flags on its own.
    let helper_findings = results
        .iter()
        .filter(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'helper'"))
        })
        .count();
    assert_eq!(
        helper_findings, 2,
        "expected both root_a's and root_b's own helper() to independently flag, got: {results:?}"
    );
}

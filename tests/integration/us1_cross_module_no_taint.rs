//! Phase 4 (specs/007-cross-module-interprocedural-taint), User Story 1, Acceptance Scenario 4:
//! an import of a function that is never actually reached by untrusted data produces no finding
//! for that import, mirroring Phase 3's own equivalent same-file/cross-file check.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn call_with_only_a_literal_argument_produces_no_cross_module_finding() {
    let base = repo_root().join("tests/fixtures/crossmodule/no_taint/packages");
    let app_root = base.join("app/src");
    let utils_root = base.join("utils/src");
    let outcome = run_scan(&[&app_root, &utils_root]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let entry_finding = results.iter().find(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'entry'"))
    });
    assert!(
        entry_finding.is_none(),
        "expected no CWE-078 finding attributed to 'entry' (only a literal argument reaches \
         run_ping), got: {results:?}"
    );

    assert!(
        results.iter().any(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'run_ping'"))
        }),
        "expected run_ping's own standalone finding to still exist, got: {results:?}"
    );
}

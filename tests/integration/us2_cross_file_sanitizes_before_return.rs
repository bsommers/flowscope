//! User Story 2, Acceptance Scenario 2 (spec.md): an imported function that fully sanitizes an
//! untrusted argument before returning it, used by the importing file only via that sanitized
//! return value at a sink, produces no finding.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn cross_file_sanitizer_before_return_suppresses_the_finding() {
    let dir = repo_root().join("tests/fixtures/crossfile/sanitized_return");
    let outcome = run_scan(&[&dir]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let entry_finding = results.iter().find(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'entry'"))
    });
    assert!(
        entry_finding.is_none(),
        "expected no CWE-078 finding for entry (sanitize() sanitizes before returning), got: \
         {results:?}"
    );
}

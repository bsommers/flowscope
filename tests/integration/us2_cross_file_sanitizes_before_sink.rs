//! User Story 2, Acceptance Scenario 1 (spec.md): an imported function that fully sanitizes an
//! untrusted argument before using it in what would otherwise be a dangerous operation produces
//! no finding for that call.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn cross_file_sanitizer_before_sink_suppresses_the_finding() {
    let dir = repo_root().join("tests/fixtures/crossfile/sanitized");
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
        "expected no CWE-078 finding for entry (run_ping_safe sanitizes before its sink), got: \
         {results:?}"
    );
}

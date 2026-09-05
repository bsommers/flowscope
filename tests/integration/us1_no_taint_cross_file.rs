//! User Story 1, Acceptance Scenario 3 (spec.md): an import of a function that is never actually
//! reached by untrusted data produces no finding for that import.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn call_with_only_a_literal_argument_produces_no_cross_file_finding() {
    let dir = repo_root().join("tests/fixtures/crossfile/no_taint");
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
        "expected no CWE-078 finding attributed to 'entry' (only a literal argument reaches \
         run_ping), got: {results:?}"
    );

    // The callee itself, analyzed as its own standalone entry point, still correctly flags —
    // this test is about the caller's specific call site, not about run_ping's own analysis.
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

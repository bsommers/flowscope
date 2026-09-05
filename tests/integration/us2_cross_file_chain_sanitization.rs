//! User Story 2 (spec.md): sanitization happening in the innermost file of a depth-3 import chain
//! suppresses the finding for the whole chain — the cross-file analog of Phase 2's own
//! multi-hop-sanitization coverage.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn sanitization_in_the_innermost_file_suppresses_the_whole_chain() {
    let dir = repo_root().join("tests/fixtures/crossfile/chain_sanitized");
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
        "expected no CWE-078 finding for entry (sink.py sanitizes two calls deep), got: \
         {results:?}"
    );
    let forward_finding = results.iter().find(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'forward'"))
    });
    assert!(
        forward_finding.is_none(),
        "expected no CWE-078 finding for forward either, got: {results:?}"
    );
}

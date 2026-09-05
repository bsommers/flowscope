//! FR-009 for the scenario actually new in this phase: a file with an unresolvable import
//! (`numpy`, never part of the scanned set) scanned *alongside* other, unrelated files in one
//! multi-file invocation still produces exactly the finding Phase 2 would have produced for it
//! standalone — its own analysis isn't disrupted merely by being scanned next to files that do
//! have real cross-file relationships with each other.
//!
//! (`us3_single_file_unaffected_by_cross_file.rs` and the full regression re-run already cover a
//! *solo* single-file invocation; this test is deliberately about the multi-file case instead.)
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn isolated_file_with_unresolvable_import_is_unaffected_by_its_scan_siblings() {
    let dir = repo_root().join("tests/fixtures/crossfile/isolated_in_multiscan");
    let outcome = run_scan(&[&dir]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();

    let isolated_finding = results.iter().any(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'isolated_entry'"))
    });
    assert!(
        isolated_finding,
        "isolated_entry's own os.system(host) call must still be found despite the unresolvable \
         numpy import and the presence of unrelated sibling files, got: {results:?}"
    );

    let cross_file_finding = results.iter().any(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'sibling_entry'"))
    });
    assert!(
        cross_file_finding,
        "sibling_a.py -> sibling_b.py's real cross-file relationship must still resolve \
         correctly alongside the isolated file, got: {results:?}"
    );

    let gap = outcome.sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .any(|n| n["descriptor"]["id"] == "flowscope/coverage-gap");
    assert!(
        !gap,
        "the unresolvable numpy import must not become a coverage gap"
    );
}

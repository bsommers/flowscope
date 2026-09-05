//! FR-006: files that import from each other, directly or in a cycle, must not fail to
//! terminate or crash the scan — the cross-file analog of Phase 2's mutual-recursion fixture,
//! now via imports between two files instead of same-file calls.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn import_cycle_terminates_and_still_finds_the_reachable_sink() {
    let dir = repo_root().join("tests/fixtures/crossfile/import_cycle");
    let outcome = run_scan(&[&dir]);

    assert!(
        outcome.exit_code == 0 || outcome.exit_code == 1,
        "expected a normal exit code, got {}",
        outcome.exit_code
    );
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.iter().any(|r| r["ruleId"] == "CWE-078"),
        "expected the reachable os.system(x) call to still be found, got: {results:?}"
    );
}

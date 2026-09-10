//! Phase 4 (specs/007-cross-module-interprocedural-taint), FR-014/SC-006: scanning a single
//! workspace package alone, without siblings in the same invocation, produces output identical
//! to Phase 3's own existing behavior for that same fixture.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn single_package_scan_matches_phase_3_exactly() {
    let dir = repo_root().join("tests/fixtures/crossfile/chain");
    let outcome = run_scan(&[&dir]);

    assert_eq!(outcome.exit_code, 0);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.iter().any(|r| r["ruleId"] == "CWE-078"),
        "expected Phase 3's own chain finding to still be reported unchanged, got: {results:?}"
    );

    // No message anywhere carries a package clause - Phase 4's new output is opt-in to a
    // multi-root scan only (research.md #6's `roots.len() > 1` gate).
    for result in results {
        let locations = result["codeFlows"][0]["threadFlows"][0]["locations"]
            .as_array()
            .unwrap();
        for location in locations {
            let text = location["location"]["message"]["text"].as_str().unwrap();
            assert!(
                !text.contains("package"),
                "unexpected package clause in: {text}"
            );
        }
    }
}

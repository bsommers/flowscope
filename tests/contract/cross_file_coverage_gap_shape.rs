//! Contract: `contracts/coverage-gap-output.md` (Phase 2), extended to the cross-file scope
//! (FR-007, SC-005, `specs/005-cross-file-interprocedural-taint`) — the coverage-gap mechanism
//! must fire correctly, with the same explicit, distinguishable shape, when the affected call
//! chain spans files, not just one. Confirms the work-budget threading survived the multi-file
//! `compute_summaries` restructuring (research.md #5).
//!
//! `FLOWSCOPE_TEST_WORK_BUDGET` is the same test-only escape hatch Phase 2 built
//! (`src/cli/mod.rs`); the real, shipped default is deliberately generous and not expected to
//! trigger on any real fixture.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan_with_env};

#[test]
fn tiny_work_budget_produces_a_coverage_gap_across_a_multi_file_call_chain() {
    let dir = repo_root().join("tests/fixtures/crossfile/coverage_gap");
    let cache_dir = std::env::temp_dir().join("flowscope-contract-test-cross-file-coverage-gap");
    let _ = std::fs::remove_dir_all(&cache_dir);

    let outcome = run_scan_with_env(
        &[&dir],
        &[
            ("FLOWSCOPE_TEST_WORK_BUDGET", "0"),
            ("FLOWSCOPE_CACHE_DIR", cache_dir.to_str().unwrap()),
        ],
    );

    let notifications = outcome.sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let gaps: Vec<&serde_json::Value> = notifications
        .iter()
        .filter(|n| n["descriptor"]["id"] == "flowscope/coverage-gap")
        .collect();
    assert!(
        !gaps.is_empty(),
        "expected at least one flowscope/coverage-gap notification, got: {notifications:?}"
    );

    for gap in &gaps {
        assert_eq!(gap["level"], "warning");
        let uri = gap["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap();
        assert!(
            uri.ends_with("entry.py") || uri.ends_with("forward.py"),
            "expected the gap's uri to name one of this fixture's two files, got: {uri}"
        );
    }

    // A coverage gap is never a fabricated vulnerability finding.
    let results = outcome.sarif["runs"][0]["results"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        results.iter().all(|r| r["ruleId"].is_string()),
        "every result must still be a real, rule-tagged finding, got: {results:?}"
    );

    let _ = std::fs::remove_dir_all(&cache_dir);
}

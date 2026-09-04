//! Contract: `contracts/coverage-gap-output.md` — an explicit, distinguishable
//! `toolExecutionNotification` when same-file summary computation can't complete within its
//! work budget (FR-006, SC-005), never a silent skip and never a fabricated `result`.
//!
//! `FLOWSCOPE_TEST_WORK_BUDGET` (a test-only escape hatch, `src/cli/mod.rs`) forces a tiny
//! budget so this is reliably reproducible without an impractically large fixture — the real,
//! shipped default (`engine::summary::DEFAULT_WORK_BUDGET`) is deliberately generous and not
//! expected to trigger on any real or held-out sample (research.md #3).
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan_with_env};

#[test]
fn tiny_work_budget_produces_an_explicit_coverage_gap_notification() {
    let file = repo_root().join("tests/fixtures/interprocedural/coverage_gap_budget.py");
    let cache_dir = std::env::temp_dir().join("flowscope-contract-test-coverage-gap");
    let _ = std::fs::remove_dir_all(&cache_dir);

    let outcome = run_scan_with_env(
        &[&file],
        &[
            ("FLOWSCOPE_TEST_WORK_BUDGET", "0"),
            ("FLOWSCOPE_CACHE_DIR", cache_dir.to_str().unwrap()),
        ],
    );

    let notifications = outcome.sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let gap = notifications
        .iter()
        .find(|n| n["descriptor"]["id"] == "flowscope/coverage-gap")
        .unwrap_or_else(|| {
            panic!("expected a flowscope/coverage-gap notification, got: {notifications:?}")
        });

    assert_eq!(gap["level"], "warning");
    assert!(
        gap["message"]["text"]
            .as_str()
            .unwrap()
            .contains("did not complete")
    );
    assert!(
        gap["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .contains("coverage_gap_budget.py")
    );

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

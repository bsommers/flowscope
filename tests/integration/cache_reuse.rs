//! FR-010, SC-004: re-scanning a file with no source changes reuses the persisted cache rather
//! than recomputing from scratch. `FLOWSCOPE_DEBUG_CACHE` (`src/cli/mod.rs`) surfaces the
//! reused-vs-computed counts to stderr so this is verifiable end-to-end through the actual CLI
//! binary, not just by internal unit test.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan_with_env};

#[test]
fn second_scan_of_an_unchanged_file_recomputes_nothing() {
    let file = repo_root().join("tests/fixtures/interprocedural/multi_hop_chain.py");
    let cache_dir = std::env::temp_dir().join("flowscope-integration-test-cache-reuse");
    let _ = std::fs::remove_dir_all(&cache_dir);

    let env = [
        ("FLOWSCOPE_CACHE_DIR", cache_dir.to_str().unwrap()),
        ("FLOWSCOPE_DEBUG_CACHE", "1"),
    ];

    let first = run_scan_with_env(&[&file], &env);
    assert_eq!(first.exit_code, 0);
    assert!(
        first.stderr.contains("computed fresh"),
        "expected the first scan to compute at least some summaries fresh, stderr: {}",
        first.stderr
    );

    let second = run_scan_with_env(&[&file], &env);
    assert_eq!(second.exit_code, 0);
    assert!(
        second.stderr.contains("0 computed fresh"),
        "expected the second scan of an unchanged file to compute nothing fresh, stderr: {}",
        second.stderr
    );

    // The two scans must still produce byte-identical findings (Principle III / FR-007).
    assert_eq!(
        first.sarif["runs"][0]["results"],
        second.sarif["runs"][0]["results"]
    );

    let _ = std::fs::remove_dir_all(&cache_dir);
}

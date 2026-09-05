//! FR-011, SC-004: re-scanning a set of files with no source changes reuses the persisted cache
//! across the whole scanned set, not just within one file — the cross-file analog of Phase 2's
//! `cache_reuse.rs`. `FLOWSCOPE_DEBUG_CACHE` (`src/cli/mod.rs`) surfaces the reused-vs-computed
//! counts per file to stderr.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan_with_env};

#[test]
fn second_scan_of_an_unchanged_multi_file_set_recomputes_nothing() {
    let dir = repo_root().join("tests/fixtures/crossfile/chain");
    let cache_dir = std::env::temp_dir().join("flowscope-integration-test-cross-file-cache-reuse");
    let _ = std::fs::remove_dir_all(&cache_dir);

    let env = [
        ("FLOWSCOPE_CACHE_DIR", cache_dir.to_str().unwrap()),
        ("FLOWSCOPE_DEBUG_CACHE", "1"),
    ];

    let first = run_scan_with_env(&[&dir], &env);
    assert_eq!(first.exit_code, 0);
    assert!(
        first.stderr.contains("computed fresh"),
        "expected the first scan to compute at least some summaries fresh, stderr: {}",
        first.stderr
    );

    let second = run_scan_with_env(&[&dir], &env);
    assert_eq!(second.exit_code, 0);
    // One debug line covers the whole (multi-file) scan — it must report zero fresh computation
    // across every file in the set on the second run.
    assert!(
        second.stderr.contains("0 computed fresh"),
        "expected zero fresh computation on the second scan of an unchanged multi-file set, \
         stderr: {}",
        second.stderr
    );

    // The two scans must still produce byte-identical findings (Principle III).
    assert_eq!(
        first.sarif["runs"][0]["results"],
        second.sarif["runs"][0]["results"]
    );

    let _ = std::fs::remove_dir_all(&cache_dir);
}

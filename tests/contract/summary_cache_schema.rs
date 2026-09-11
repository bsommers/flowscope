//! Contract: `contracts/summary-cache-schema.md` — a fresh scan creates
//! `.flowscope/summary-cache.json` matching the documented shape; a corrupted or
//! `cache_version`-mismatched cache file is discarded (a clean miss) and the scan still
//! succeeds (ADR 0003: the cache is a performance optimization, never a correctness
//! requirement).
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan_with_env};
use std::fs;

fn fixture() -> std::path::PathBuf {
    repo_root()
        .join("tests/fixtures/synth/corpus/python/cwe-078-os-command-injection/vuln_variant_2.py")
}

#[test]
fn fresh_scan_creates_a_cache_file_matching_the_documented_shape() {
    let cache_dir = std::env::temp_dir().join("flowscope-contract-test-cache-schema-fresh");
    let _ = fs::remove_dir_all(&cache_dir);

    let outcome = run_scan_with_env(
        &[&fixture()],
        &[("FLOWSCOPE_CACHE_DIR", cache_dir.to_str().unwrap())],
    );
    assert_eq!(outcome.exit_code, 0);

    let cache_file = cache_dir.join("summary-cache.json");
    assert!(
        cache_file.exists(),
        "expected a cache file to be created at {cache_file:?}"
    );

    let doc: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cache_file).unwrap()).expect("valid JSON");
    // Phase 3 (specs/005-cross-file-interprocedural-taint, contracts/
    // summary-cache-schema-addendum.md) bumped cache_version to 2 since compute_key's inputs
    // changed (the function's own file path is now hashed too). Phase 23 (design spec 3.2,
    // "Field-Sensitive Class Instance Summaries") bumps it again to 3: `FunctionSummary` gained
    // `field_sink_paths`/`field_mutation_paths`, and a pre-Phase-23 entry has no such data.
    assert_eq!(doc["cache_version"], 3);
    let summaries = doc["summaries"].as_object().expect("summaries object");
    assert!(
        !summaries.is_empty(),
        "expected at least one cached summary"
    );

    let (_, entry) = summaries.iter().next().unwrap();
    assert!(entry["function_name"].is_string());
    assert!(entry["file"].is_string());
    assert!(entry["cwe_id"].is_string());
    assert!(entry["param_reaches_sink"].is_object());
    assert!(entry["param_reaches_return"].is_object());
    assert!(entry["field_reaches_sink"].is_object());
    assert!(entry["field_reaches_mutation"].is_object());

    let _ = fs::remove_dir_all(&cache_dir);
}

#[test]
fn corrupt_cache_file_is_discarded_and_the_scan_still_succeeds() {
    let cache_dir = std::env::temp_dir().join("flowscope-contract-test-cache-schema-corrupt");
    let _ = fs::remove_dir_all(&cache_dir);
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(
        cache_dir.join("summary-cache.json"),
        b"not valid json at all",
    )
    .unwrap();

    let outcome = run_scan_with_env(
        &[&fixture()],
        &[("FLOWSCOPE_CACHE_DIR", cache_dir.to_str().unwrap())],
    );
    assert_eq!(
        outcome.exit_code, 0,
        "a corrupt cache file must never fail the scan"
    );
    assert!(
        outcome.sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["ruleId"] == "CWE-078"),
        "the scan must still produce correct findings despite the corrupt cache"
    );

    let _ = fs::remove_dir_all(&cache_dir);
}

#[test]
fn version_mismatched_cache_file_is_discarded_and_the_scan_still_succeeds() {
    let cache_dir = std::env::temp_dir().join("flowscope-contract-test-cache-schema-version");
    let _ = fs::remove_dir_all(&cache_dir);
    fs::create_dir_all(&cache_dir).unwrap();
    fs::write(
        cache_dir.join("summary-cache.json"),
        br#"{"cache_version": 999, "summaries": {}}"#,
    )
    .unwrap();

    let outcome = run_scan_with_env(
        &[&fixture()],
        &[("FLOWSCOPE_CACHE_DIR", cache_dir.to_str().unwrap())],
    );
    assert_eq!(
        outcome.exit_code, 0,
        "a version-mismatched cache file must never fail the scan"
    );
    assert!(
        outcome.sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["ruleId"] == "CWE-078"),
        "the scan must still produce correct findings despite the version mismatch"
    );

    let _ = fs::remove_dir_all(&cache_dir);
}

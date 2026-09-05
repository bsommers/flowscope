//! User Story 3, Acceptance Scenario 2 (spec.md): a finding entirely within one file (no
//! cross-file flow) is unaffected by this feature — every step names the same file, matching
//! Phase 2's existing behavior.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn single_file_finding_has_one_file_across_every_step() {
    let file = repo_root().join("tests/fixtures/interprocedural/multi_hop_chain.py");
    let outcome = run_scan(&[&file]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let finding = results
        .iter()
        .find(|r| r["ruleId"] == "CWE-078")
        .unwrap_or_else(|| panic!("expected a CWE-078 finding, got: {results:?}"));

    let locations = finding["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();
    assert!(locations.len() >= 2, "expected at least source and sink");

    let files: std::collections::HashSet<&str> = locations
        .iter()
        .map(|l| {
            l["location"]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
        })
        .collect();
    assert_eq!(
        files.len(),
        1,
        "expected every step of a single-file finding to share one file, got: {files:?}"
    );
}

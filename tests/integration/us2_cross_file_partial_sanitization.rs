//! User Story 2, Acceptance Scenario 3 (spec.md): an imported function that sanitizes one of two
//! parameters but not the other still produces a finding for the caller's untrusted data reaching
//! the unsanitized parameter.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn unsanitized_parameter_still_produces_a_cross_file_finding() {
    let dir = repo_root().join("tests/fixtures/crossfile/partial_sanitized");
    let outcome = run_scan(&[&dir]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let finding = results
        .iter()
        .find(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'entry'"))
        })
        .unwrap_or_else(|| {
            panic!(
                "expected a CWE-078 finding attributed to 'entry' (y reaches the unsanitized \
                 parameter), got: {results:?}"
            )
        });

    let locations = finding["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();
    let files: std::collections::HashSet<&str> = locations
        .iter()
        .map(|l| {
            l["location"]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
        })
        .collect();
    assert!(
        files.iter().any(|f| f.ends_with("entry.py")),
        "expected a step in entry.py, got files: {files:?}"
    );
    assert!(
        files.iter().any(|f| f.ends_with("utils.py")),
        "expected a step in utils.py, got files: {files:?}"
    );
}

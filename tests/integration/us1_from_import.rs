//! User Story 1, Acceptance Scenario 1 (spec.md): a `from x import y` cross-file call produces a
//! finding whose path spans both files.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn from_import_call_produces_a_cross_file_finding() {
    let dir = repo_root().join("tests/fixtures/crossfile/from_import");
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
            panic!("expected a CWE-078 finding attributed to 'entry', got: {results:?}")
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

    let messages: Vec<&str> = locations
        .iter()
        .map(|l| l["location"]["message"]["text"].as_str().unwrap())
        .collect();
    assert!(
        messages
            .iter()
            .any(|m| m.contains("in function 'run_ping'")),
        "expected a step attributed to 'run_ping', got: {messages:?}"
    );
}

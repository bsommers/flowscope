//! User Story 1, Acceptance Scenario 2 (spec.md): an imported function that returns untrusted
//! data unmodified, used directly in a dangerous operation by the importing file, produces a
//! finding whose path spans both files — the cross-file analog of Phase 2's
//! `vuln_variant_2.py`-style return-forwarding coverage. Added during `/speckit-analyze`
//! remediation (T035) — the original task set only covered argument-forwarding shapes.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn imported_function_returning_tainted_data_produces_a_cross_file_finding() {
    let dir = repo_root().join("tests/fixtures/crossfile/return_forward");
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
}

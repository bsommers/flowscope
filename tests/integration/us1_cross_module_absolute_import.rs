//! Phase 4 (specs/007-cross-module-interprocedural-taint), User Story 1, Acceptance Scenario 1:
//! an absolute import naming another package in the workspace (`from utils.helpers import
//! run_ping`) produces a finding whose path spans both package roots.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn absolute_cross_package_import_produces_a_finding_spanning_both_roots() {
    let base = repo_root().join("tests/fixtures/crossmodule/absolute_import/packages");
    let app_root = base.join("app/src");
    let utils_root = base.join("utils/src");
    let outcome = run_scan(&[&app_root, &utils_root]);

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
        files.iter().any(|f| f.ends_with("helpers.py")),
        "expected a step in helpers.py, got files: {files:?}"
    );
}

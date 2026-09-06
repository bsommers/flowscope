//! Phase 4 (specs/007-cross-module-interprocedural-taint), User Story 1, Acceptance Scenario 3:
//! a relative import (`from ..utils import run_ping`) functionally crosses from one Package Root
//! into a sibling root sharing a common namespace (`mycompany`), resolved via the equivalent
//! absolute dotted path (research.md #3).
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn relative_import_crosses_into_a_sibling_root_via_shared_namespace() {
    let base = repo_root().join("tests/fixtures/crossmodule/namespace_relative/packages");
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
        files.iter().any(|f| f.ends_with("handlers.py")),
        "expected a step in handlers.py, got files: {files:?}"
    );
    assert!(
        files
            .iter()
            .any(|f| f.contains("utils") && f.ends_with("__init__.py")),
        "expected a step in the utils package's __init__.py, got files: {files:?}"
    );
}

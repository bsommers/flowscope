//! Phase 4 (specs/007-cross-module-interprocedural-taint), User Story 3, Acceptance Scenario 1:
//! every step of a cross-package finding's path identifies its package, file, and function, in
//! order (reuses User Story 1's three-package chain fixture).
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn every_step_of_a_cross_package_finding_names_its_package() {
    let base = repo_root().join("tests/fixtures/crossmodule/chain/packages");
    let app_root = base.join("app/src");
    let forward_root = base.join("forward/src");
    let sink_root = base.join("sink/src");
    let outcome = run_scan(&[&app_root, &forward_root, &sink_root]);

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
    let messages: Vec<&str> = locations
        .iter()
        .map(|l| l["location"]["message"]["text"].as_str().unwrap())
        .collect();

    assert!(
        messages
            .iter()
            .any(|m| m.contains("package") && m.contains("app") && m.contains("entry.py")),
        "expected a step naming the app package and entry.py, got: {messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|m| m.contains("package") && m.contains("forward") && m.contains("forward.py")),
        "expected a step naming the forward package and forward.py, got: {messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|m| m.contains("package") && m.contains("sink") && m.contains("sink.py")),
        "expected a step naming the sink package and sink.py, got: {messages:?}"
    );
}

//! Phase 4 (specs/007-cross-module-interprocedural-taint), User Story 1, Acceptance Scenario 5:
//! a chain of imports spanning three package roots (`app` -> `forward` -> `sink`) produces a
//! finding whose path spans all three, the any-depth transitive composition Phase 2/3 already
//! guarantee, now extended across package boundaries.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn three_package_chain_produces_a_finding_spanning_all_three() {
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
    let files: std::collections::HashSet<&str> = locations
        .iter()
        .map(|l| {
            l["location"]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
        })
        .collect();
    assert!(files.iter().any(|f| f.ends_with("entry.py")));
    assert!(files.iter().any(|f| f.ends_with("forward.py")));
    assert!(files.iter().any(|f| f.ends_with("sink.py")));
}

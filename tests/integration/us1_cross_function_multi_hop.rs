//! User Story 1 (spec.md), Acceptance Scenario 4 (`/speckit-clarify` multi-hop decision): a
//! 3-function same-file chain (entry -> forward -> run_sink) produces a finding, attributed to
//! `entry`, whose path spans all three functions, in call order — transitive composition of any
//! depth, not just a single caller/callee hop. (Every function in the chain is also
//! independently analyzed as its own standalone entry point, per Phase 1's unchanged
//! per-function model — `forward` and `run_sink` each get their own additional, shorter
//! findings too; this test only asserts on the one attributed to `entry`.)
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

fn fixture() -> std::path::PathBuf {
    repo_root().join("tests/fixtures/interprocedural/multi_hop_chain.py")
}

#[test]
fn three_function_chain_produces_one_finding_spanning_all_three() {
    let outcome = run_scan(&[&fixture()]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let entry_finding = results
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

    let locations = entry_finding["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();
    let messages: Vec<&str> = locations
        .iter()
        .map(|l| l["location"]["message"]["text"].as_str().unwrap())
        .collect();

    for function in ["entry", "forward", "run_sink"] {
        assert!(
            messages
                .iter()
                .any(|m| m.contains(&format!("in function '{function}'"))),
            "expected a step in function '{function}', got messages: {messages:?}"
        );
    }
}

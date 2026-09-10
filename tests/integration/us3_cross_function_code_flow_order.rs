//! User Story 3 (spec.md), Acceptance Scenario 1: a cross-function finding's path is strictly
//! ordered — source, each crossing call, sink — spanning every function in the chain, with no
//! step omitted or out of order (FR-009).
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn multi_hop_finding_path_is_strictly_ordered_across_all_three_functions() {
    let file = repo_root().join("tests/fixtures/interprocedural/multi_hop_chain.py");
    let outcome = run_scan(&[&file]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let entry_finding = results
        .iter()
        .find(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'entry'"))
        })
        .expect("expected a CWE-078 finding attributed to 'entry'");

    let locations = entry_finding["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();
    let messages: Vec<&str> = locations
        .iter()
        .map(|l| l["location"]["message"]["text"].as_str().unwrap())
        .collect();

    assert!(
        messages.first().unwrap().starts_with("source:")
            && messages.first().unwrap().contains("'entry'"),
        "path must start at entry's own source, got: {messages:?}"
    );
    assert!(
        messages.last().unwrap().starts_with("sink:")
            && messages.last().unwrap().contains("'run_sink'"),
        "path must end at run_sink's own sink, got: {messages:?}"
    );

    // Every function in the chain must appear, and in call order: entry, then forward, then
    // run_sink — no step omitted, none out of order.
    let first_index = |name: &str| {
        messages
            .iter()
            .position(|m| m.contains(&format!("in function '{name}'")))
            .unwrap_or_else(|| panic!("expected a step in function '{name}', got: {messages:?}"))
    };
    let entry_pos = first_index("entry");
    let forward_pos = first_index("forward");
    let run_sink_pos = first_index("run_sink");
    assert!(
        entry_pos < forward_pos && forward_pos < run_sink_pos,
        "expected entry -> forward -> run_sink order, got positions {entry_pos}, {forward_pos}, {run_sink_pos} in: {messages:?}"
    );

    // Also confirm the crossing step itself (the call site) is present as its own step, not
    // merged into either endpoint (research.md #5).
    assert!(
        messages
            .iter()
            .any(|m| m.contains("propagator: call to 'forward'")),
        "expected a distinct crossing step for the call into 'forward', got: {messages:?}"
    );
    assert!(
        messages
            .iter()
            .any(|m| m.contains("propagator: call to 'run_sink'")),
        "expected a distinct crossing step for the call into 'run_sink', got: {messages:?}"
    );
}

//! User Story 3 (spec.md), Acceptance Scenario 2: a finding entirely within one function is
//! unaffected by this feature — every step in its path carries the same function name (the new,
//! additive `CodeFlowStep.function` field, `data-model.md`), never fragmented across functions
//! it never actually crossed.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn single_function_finding_has_one_function_across_every_step() {
    // run(host, other_host): safe = shlex.quote(host); safe = other_host; os.system(safe) — a
    // single-function flow with an intermediate propagator step, no same-file call at all.
    let file = repo_root().join("tests/fixtures/edge_cases/retaint_after_sanitize.py");
    let outcome = run_scan(&[&file]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let finding = results
        .iter()
        .find(|r| r["ruleId"] == "CWE-078")
        .expect("expected a CWE-078 finding");

    let locations = finding["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();
    assert!(
        locations.len() >= 3,
        "expected source, propagator, and sink steps, got: {locations:?}"
    );

    let messages: Vec<&str> = locations
        .iter()
        .map(|l| l["location"]["message"]["text"].as_str().unwrap())
        .collect();
    assert!(
        messages.iter().all(|m| m.contains("in function 'run'")),
        "every step of a single-function finding must carry the same function, got: {messages:?}"
    );
}

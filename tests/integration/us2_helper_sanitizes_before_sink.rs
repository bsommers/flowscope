//! User Story 2 (spec.md), Acceptance Scenario 1: a same-file helper that fully sanitizes an
//! untrusted argument before using it at what would otherwise be a dangerous operation produces
//! no cross-function finding for the caller.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn helper_sanitizing_before_its_own_sink_produces_no_finding() {
    let file = repo_root().join("tests/fixtures/interprocedural/helper_sanitizes_before_sink.py");
    let outcome = run_scan(&[&file]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let cwe_078: Vec<&serde_json::Value> = results
        .iter()
        .filter(|r| r["ruleId"] == "CWE-078")
        .collect();
    assert!(
        cwe_078.is_empty(),
        "run_ping_safe sanitizes its parameter before the sink; expected no CWE-078 finding, got: {cwe_078:?}"
    );
}

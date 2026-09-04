//! User Story 2 (spec.md): sanitization two calls deep in a chain (entry -> forward ->
//! sanitizing_sink) suppresses the finding — precision must hold transitively, not just for a
//! single caller/callee hop (`/speckit-clarify` decision).
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn sanitization_two_calls_deep_suppresses_the_finding() {
    let file = repo_root().join("tests/fixtures/interprocedural/multi_hop_sanitization.py");
    let outcome = run_scan(&[&file]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let cwe_078: Vec<&serde_json::Value> = results
        .iter()
        .filter(|r| r["ruleId"] == "CWE-078")
        .collect();
    assert!(
        cwe_078.is_empty(),
        "sanitizing_sink sanitizes its parameter before the sink, two calls below entry; \
         expected no CWE-078 finding anywhere in the chain, got: {cwe_078:?}"
    );
}

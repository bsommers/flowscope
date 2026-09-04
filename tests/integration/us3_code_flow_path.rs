//! User Story 3 (spec.md): a finding with an intermediate assignment reports the full ordered
//! path, not just the sink location (FR-006).
//!
//! Uses a same-file, single-function fixture deliberately: `vuln_variant_2.py` (this test's
//! original Phase 1 fixture, source and sink split across a caller/helper pair) is now composed
//! cross-function by Phase 2 (`specs/004-intrafile-function-summaries`) — its path correctly
//! descends into the callee's own source line, which is *physically later in the file* than the
//! caller's subsequent steps, so raw line numbers are no longer globally monotonic even though
//! the path is still causally ordered (see `us1_cross_function_multi_hop.rs` and
//! `us3_cross_function_code_flow_order.rs` for that property, checked the right way for a
//! cross-function path). This test's own intent — an intermediate propagator step within one
//! function — is still exactly served by a genuinely single-function fixture instead.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn intermediate_assignment_appears_in_order() {
    // run(host, other_host): safe = shlex.quote(host); safe = other_host; os.system(safe) — an
    // intermediate propagator step (the second assignment) between the source (`other_host`)
    // and the sink, entirely within one function.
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

    let lines: Vec<i64> = locations
        .iter()
        .map(|l| {
            l["location"]["physicalLocation"]["region"]["startLine"]
                .as_i64()
                .unwrap()
        })
        .collect();
    let mut sorted = lines.clone();
    sorted.sort();
    assert_eq!(
        lines, sorted,
        "code flow steps must appear in the order data actually moved through them"
    );
}

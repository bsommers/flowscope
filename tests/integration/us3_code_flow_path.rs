//! User Story 3 (spec.md): a finding with an intermediate assignment reports the full ordered
//! path, not just the sink location (FR-006).
#[path = "../common/mod.rs"]
mod common;

use common::{run_scan, synth_python_dir};

#[test]
fn intermediate_assignment_appears_in_order() {
    // ping_host: command = _build_ping_command(host); os.system(command) — an intermediate
    // propagator step between the source (parameter `host`) and the sink.
    let file = synth_python_dir("cwe-078-os-command-injection").join("vuln_variant_2.py");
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

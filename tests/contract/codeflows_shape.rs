//! FR-006 / contracts/cli-interface.md's worked example: `codeFlows[0].threadFlows[0].locations`
//! matches the documented shape (each entry has a `location` and a `message`).
#[path = "../common/mod.rs"]
mod common;

use common::{run_scan, synth_python_dir};

#[test]
fn code_flow_locations_have_the_documented_shape() {
    let file = synth_python_dir("cwe-078-os-command-injection").join("vuln_variant_1.py");
    let outcome = run_scan(&[&file]);

    let finding = outcome.sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["ruleId"] == "CWE-078")
        .expect("expected a CWE-078 finding");

    let code_flows = finding["codeFlows"].as_array().unwrap();
    assert_eq!(code_flows.len(), 1);
    let thread_flows = code_flows[0]["threadFlows"].as_array().unwrap();
    assert_eq!(thread_flows.len(), 1);
    let locations = thread_flows[0]["locations"].as_array().unwrap();
    assert!(
        locations.len() >= 2,
        "expects at least a source and a sink step"
    );

    for step in locations {
        assert!(step["location"]["physicalLocation"]["region"]["startLine"].is_u64());
        assert!(step["location"]["message"]["text"].is_string());
    }
}

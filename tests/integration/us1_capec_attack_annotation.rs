//! User Story 1: Understand real-world exploitation context for a finding.
//! (specs/002-capec-attack-annotation)

#[path = "../common/mod.rs"]
mod common;

use common::{run_raw, run_scan, synth_python_dir};

#[test]
fn cwe_078_finding_annotated_with_capec_and_attack_in_sarif() {
    let file = synth_python_dir("cwe-078-os-command-injection").join("vuln_variant_1.py");
    let outcome = run_scan(&[&file]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();

    let finding = results
        .iter()
        .find(|r| r["ruleId"] == "CWE-078")
        .expect("CWE-078 finding expected");

    let taxa = finding["taxa"].as_array().expect("taxa must be present");
    assert_eq!(taxa.len(), 4);

    assert_eq!(taxa[0]["id"], "CWE-078");
    assert_eq!(taxa[0]["toolComponent"]["name"], "CWE");
    assert_eq!(taxa[0]["toolComponent"]["index"], 0);

    assert_eq!(taxa[1]["id"], "CAPEC-88");
    assert_eq!(taxa[1]["toolComponent"]["name"], "CAPEC");
    assert_eq!(taxa[1]["toolComponent"]["index"], 1);

    assert_eq!(taxa[2]["id"], "T1059");
    assert_eq!(taxa[2]["toolComponent"]["name"], "ATT&CK");
    assert_eq!(taxa[2]["toolComponent"]["index"], 2);

    assert_eq!(taxa[3]["id"], "T1059.004");
    assert_eq!(taxa[3]["toolComponent"]["name"], "ATT&CK");
    assert_eq!(taxa[3]["toolComponent"]["index"], 2);
}

#[test]
fn cwe_089_finding_annotated_with_capec_and_attack_in_sarif() {
    let file = synth_python_dir("cwe-089-sql-injection").join("vuln_variant_1.py");
    let outcome = run_scan(&[&file]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();

    let finding = results
        .iter()
        .find(|r| r["ruleId"] == "CWE-089")
        .expect("CWE-089 finding expected");

    let taxa = finding["taxa"].as_array().expect("taxa must be present");
    assert_eq!(taxa.len(), 3);

    assert_eq!(taxa[0]["id"], "CWE-089");
    assert_eq!(taxa[0]["toolComponent"]["name"], "CWE");
    assert_eq!(taxa[0]["toolComponent"]["index"], 0);

    assert_eq!(taxa[1]["id"], "CAPEC-66");
    assert_eq!(taxa[1]["toolComponent"]["name"], "CAPEC");
    assert_eq!(taxa[1]["toolComponent"]["index"], 1);

    assert_eq!(taxa[2]["id"], "T1190");
    assert_eq!(taxa[2]["toolComponent"]["name"], "ATT&CK");
    assert_eq!(taxa[2]["toolComponent"]["index"], 2);
}

#[test]
fn cwe_078_finding_annotated_in_markdown_report() {
    let file = synth_python_dir("cwe-078-os-command-injection").join("vuln_variant_1.py");
    let outcome = run_raw(&["scan", "--source-mode", "all-params", file.to_str().unwrap(), "--format", "markdown"]);

    assert_eq!(outcome.exit_code, 0);
    assert!(
        outcome.stdout.contains(
            "**MITRE ATT&CK / CAPEC:** CAPEC-88 (OS Command Injection) → T1059, T1059.004"
        )
    );
}

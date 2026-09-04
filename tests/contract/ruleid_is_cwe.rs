//! FR-004: `ruleId` is always a bare CWE identifier, never a taintscope-internal code — the
//! remap-free contract User Story 2 exists for.
#[path = "../common/mod.rs"]
mod common;

use common::{rule_ids, run_scan, synth_python_dir};

#[test]
fn every_rule_id_is_a_bare_cwe_identifier() {
    let file = synth_python_dir("cwe-078-os-command-injection").join("vuln_variant_1.py");
    let outcome = run_scan(&[&file]);

    let ids = rule_ids(&outcome.sarif);
    assert!(!ids.is_empty());
    for id in ids {
        assert!(
            id.starts_with("CWE-") && id["CWE-".len()..].chars().all(|c| c.is_ascii_digit()),
            "ruleId {id:?} is not a bare CWE-### identifier"
        );
    }
}

#[test]
fn driver_rules_ids_are_also_bare_cwe_identifiers() {
    let file = synth_python_dir("cwe-078-os-command-injection").join("vuln_variant_1.py");
    let outcome = run_scan(&[&file]);

    let rules = outcome.sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    assert!(!rules.is_empty());
    for rule in rules {
        let id = rule["id"].as_str().unwrap();
        assert!(
            id.starts_with("CWE-"),
            "driver rule id {id:?} is not a CWE identifier"
        );
    }
}

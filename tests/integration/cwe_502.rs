//! CWE-502 (Deserialization of Untrusted Data): Acceptance Scenarios 1-3 (spec.md User Story 1).
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan, synth_python_dir};

fn dir() -> std::path::PathBuf {
    synth_python_dir("cwe-502-deserialization-of-untrusted-data")
}

#[test]
fn negative_sample_not_flagged() {
    // Uses json.loads, not pickle.loads — a different, safe deserializer, not "pickle.loads
    // with added validation".
    let outcome = run_scan(&[&dir().join("negative_1.py")]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-502"),
        "json.loads negative sample should not be flagged"
    );
}

#[test]
fn vuln_variant_1_flagged() {
    let outcome = run_scan(&[&dir().join("vuln_variant_1.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-502"));
}

#[test]
fn vuln_variant_2_flagged() {
    let outcome = run_scan(&[&dir().join("vuln_variant_2.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-502"));
}

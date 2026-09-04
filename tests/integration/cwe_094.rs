//! CWE-094 (Code Injection): Acceptance Scenarios 1-3 (spec.md User Story 1).
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan, synth_python_dir};

fn dir() -> std::path::PathBuf {
    synth_python_dir("cwe-094-code-injection")
}

#[test]
fn negative_sample_not_flagged() {
    // Never calls eval() at all — dispatches on a fixed set of operation names instead.
    let outcome = run_scan(&[&dir().join("negative_1.py")]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-094"),
        "negative sample never reaches eval(), should not be flagged"
    );
}

#[test]
fn vuln_variant_1_flagged() {
    let outcome = run_scan(&[&dir().join("vuln_variant_1.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-094"));
}

#[test]
fn vuln_variant_2_flagged() {
    let outcome = run_scan(&[&dir().join("vuln_variant_2.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-094"));
}

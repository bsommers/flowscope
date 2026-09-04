//! CWE-079 (Cross-Site Scripting): Acceptance Scenarios 1-3 (spec.md User Story 1).
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan, synth_python_dir};

fn dir() -> std::path::PathBuf {
    synth_python_dir("cwe-079-cross-site-scripting")
}

#[test]
fn negative_sample_not_flagged() {
    let outcome = run_scan(&[&dir().join("negative_1.py")]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-079"),
        "html.escape-sanitized negative sample should not be flagged"
    );
}

#[test]
fn vuln_variant_1_flagged_fstring() {
    let outcome = run_scan(&[&dir().join("vuln_variant_1.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-079"));
}

#[test]
fn vuln_variant_2_flagged() {
    let outcome = run_scan(&[&dir().join("vuln_variant_2.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-079"));
}

#[test]
fn vuln_variant_3_flagged_concatenation() {
    let outcome = run_scan(&[&dir().join("vuln_variant_3.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-079"));
}

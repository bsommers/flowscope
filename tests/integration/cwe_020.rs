//! CWE-020 (Improper Input Validation): Acceptance Scenarios 1-3 (spec.md User Story 1).
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan, synth_python_dir};

fn dir() -> std::path::PathBuf {
    synth_python_dir("cwe-020-improper-input-validation")
}

#[test]
fn negative_sample_not_flagged() {
    let outcome = run_scan(&[&dir().join("negative_1.py")]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-020"),
        "bounds-checked negative sample should not be flagged"
    );
}

#[test]
fn vuln_variant_1_flagged() {
    let outcome = run_scan(&[&dir().join("vuln_variant_1.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-020"));
}

#[test]
fn vuln_variant_2_flagged() {
    // Caught via the same-function helper `_new_buffer`'s own body (its own parameter reaches
    // the list-repetition sink directly), not interprocedural tracking — see
    // engine::propagate's module doc.
    let outcome = run_scan(&[&dir().join("vuln_variant_2.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-020"));
}

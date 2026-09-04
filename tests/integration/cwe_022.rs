//! CWE-022 (Path Traversal): Acceptance Scenarios 1-3 (spec.md User Story 1).
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan, synth_python_dir};

fn dir() -> std::path::PathBuf {
    synth_python_dir("cwe-022-path-traversal")
}

#[test]
fn negative_sample_not_flagged() {
    // Validated via os.path.realpath/join + a startswith guard clause on the derived path.
    let outcome = run_scan(&[&dir().join("negative_1.py")]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-022"),
        "canonicalized+checked negative sample should not be flagged"
    );
}

#[test]
fn vuln_variant_1_flagged() {
    // May also carry a CWE-434 finding (shared `open` sink pattern) — that's expected, see
    // rules/python/cwe-022.yaml.
    let outcome = run_scan(&[&dir().join("vuln_variant_1.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-022"));
}

#[test]
fn vuln_variant_2_flagged() {
    // Caught in the caller `read_user_file`: `_resolve_path`'s conservatively-tainted return
    // reaches `open` in the same function — see engine::propagate's module doc.
    let outcome = run_scan(&[&dir().join("vuln_variant_2.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-022"));
}

//! CWE-434 (Unrestricted Upload of File with Dangerous Type).
//!
//! The written file's type is decided by the final path component. When that component is
//! validated or generated, a tainted `upload_dir` prefix is not flagged as CWE-434; this holds
//! for both `dir + "/" + name` and `os.path.join(dir, name)`.
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan, synth_python_dir};

fn dir() -> std::path::PathBuf {
    synth_python_dir("cwe-434-unrestricted-file-upload")
}

#[test]
fn negative_sample_not_flagged() {
    let outcome = run_scan(&[&dir().join("negative_1.py")]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-434"),
        "extension-sanitized negative sample should not be flagged for CWE-434"
    );
}

#[test]
fn vuln_variant_1_flagged() {
    let outcome = run_scan(&[&dir().join("vuln_variant_1.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-434"));
}

#[test]
fn vuln_variant_2_flagged() {
    let outcome = run_scan(&[&dir().join("vuln_variant_2.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-434"));
}

fn join_fixture(name: &str) -> std::path::PathBuf {
    common::repo_root()
        .join("tests/fixtures/edge_cases/cwe_434_join")
        .join(name)
}

#[test]
fn os_path_join_with_unvalidated_filename_flagged() {
    let outcome = run_scan(&[&join_fixture("join_unvalidated.py")]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-434"),
        "os.path.join(upload_dir, filename) with no type check must be flagged"
    );
}

#[test]
fn os_path_join_with_validated_filename_not_flagged() {
    let outcome = run_scan(&[&join_fixture("join_validated.py")]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-434"),
        "a type-checked final path component must not be flagged as CWE-434"
    );
}

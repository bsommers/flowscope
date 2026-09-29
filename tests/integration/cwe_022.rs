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

#[test]
fn archive_extraction_tar_extractall_flagged() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let file_path = dir.path().join("archiver.py");
    let py_code = r#"
import tarfile

def restore(dest, arc):
    with tarfile.open(arc, "r:gz") as tar:
        tar.extractall(dest)
"#;
    std::fs::write(&file_path, py_code).expect("write python file");
    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-022"),
        "tar.extractall without filter should be flagged as CWE-022"
    );
}

#[test]
fn archive_extraction_tar_extractall_filter_data_not_flagged() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let file_path = dir.path().join("safe_archiver.py");
    let py_code = r#"
import tarfile

def restore(dest):
    with tarfile.open("safe.tar.gz", "r:gz") as tar:
        tar.extractall(dest, filter="data")
"#;
    std::fs::write(&file_path, py_code).expect("write python file");
    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-022"),
        "tar.extractall with filter='data' should NOT be flagged as CWE-022"
    );
}

#[test]
fn archive_extraction_zipfile_extractall_flagged() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let file_path = dir.path().join("zip_archiver.py");
    let py_code = r#"
import zipfile

def extract_zip(dest, arc):
    with zipfile.ZipFile(arc, "r") as zf:
        zf.extractall(dest)
"#;
    std::fs::write(&file_path, py_code).expect("write python file");
    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-022"),
        "zipfile.extractall should be flagged as CWE-022"
    );
}

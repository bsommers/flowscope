//! Integration test for Zip Slip / Archive Extraction Path Traversal (CWE-022).
//! Tests detection of tarfile and zipfile archive member extraction without path sanitization.

#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};

#[test]
fn test_tarfile_extractall_zipslip_detected() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let file_path = dir.path().join("archiver.py");
    let py_code = r#"
import tarfile

def unpack(dest, archive):
    with tarfile.open(archive, "r:gz") as tar:
        tar.extractall(dest)
"#;
    std::fs::write(&file_path, py_code).expect("write file");
    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-022"),
        "tar.extractall without filter must be detected as CWE-022"
    );
}

#[test]
fn test_tarfile_extract_member_detected() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let file_path = dir.path().join("archiver_single.py");
    let py_code = r#"
import tarfile

def unpack_member(dest, archive):
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar.getmembers():
            tar.extract(member, dest)
"#;
    std::fs::write(&file_path, py_code).expect("write file");
    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-022"),
        "tar.extract without validation must be detected as CWE-022"
    );
}

#[test]
fn test_zipfile_extractall_detected() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let file_path = dir.path().join("zip_unpack.py");
    let py_code = r#"
import zipfile

def extract_zip(dest, arc):
    with zipfile.ZipFile(arc, "r") as zf:
        zf.extractall(dest)
"#;
    std::fs::write(&file_path, py_code).expect("write file");
    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-022"),
        "zipfile.extractall must be detected as CWE-022"
    );
}

#[test]
fn test_tarfile_data_filter_sanitized_not_detected() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let file_path = dir.path().join("safe_archiver.py");
    let py_code = r#"
import tarfile

def safe_unpack(dest, archive):
    with tarfile.open(archive, "r:gz") as tar:
        tar.extractall(dest, filter="data")
"#;
    std::fs::write(&file_path, py_code).expect("write file");
    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-022"),
        "tar.extractall with filter='data' must NOT be flagged as CWE-022"
    );
}

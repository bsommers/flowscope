//! Eval-plan P0.1 / P0.2 / P1.1: CWE-079 `write` scoping, `os.open` family guards, and
//! interprocedural call-sink composition for return-value sinks.
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};

fn p0(name: &str) -> std::path::PathBuf {
    common::repo_root()
        .join("tests/fixtures/edge_cases/eval_p0")
        .join(name)
}

#[test]
fn file_and_fd_writes_not_flagged_as_xss() {
    let outcome = run_scan(&[&p0("xss_file_write_safe.py")]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-079"),
        "f.write / os.write on a file or fd is not an HTTP response sink"
    );
}

#[test]
fn wfile_write_still_flagged_as_xss() {
    let outcome = run_scan(&[&p0("xss_response_write.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-079"));
}

#[test]
fn interprocedural_call_sink_composes_for_return_value_sink() {
    let outcome = run_scan(&[&p0("xss_interproc_call_sink.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-079"));
}

#[test]
fn os_open_write_flags_flagged_as_upload() {
    let outcome = run_scan(&[&p0("os_open_write_upload.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-434"));
}

#[test]
fn os_open_rdonly_not_flagged_as_upload() {
    let outcome = run_scan(&[&p0("os_open_read.py")]);
    assert!(!contains_rule(&outcome.sarif, "CWE-434"));
}

#[test]
fn os_open_rdonly_traversal_flagged() {
    let outcome = run_scan(&[&p0("os_open_read.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-022"));
}

#[test]
fn os_open_write_flags_skip_cwe_022_like_write_mode_open() {
    let outcome = run_scan(&[&p0("os_open_write_traversal.py")]);
    assert!(!contains_rule(&outcome.sarif, "CWE-022"));
}

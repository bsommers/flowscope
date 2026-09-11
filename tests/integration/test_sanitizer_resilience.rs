#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;
use tempfile::tempdir;

#[test]
fn test_python_allowlist_membership_positive_guard_sanitizes() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("allowlist.py");
    let py_code = r#"
import os

ALLOWED_COMMANDS = {"status", "health", "metrics"}

def handle_request(user_cmd):
    if user_cmd in ALLOWED_COMMANDS:
        os.system(user_cmd)
"#;
    fs::write(&file_path, py_code).expect("write file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-078"),
        "Allowlist membership positive guard should sanitize taint, but got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_python_regex_guard_positive_branch_sanitizes() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("regex_guard.py");
    let py_code = r#"
import os
import re

def handle_request(user_cmd):
    if re.match(r"^[a-zA-Z0-9_-]+$", user_cmd):
        os.system(user_cmd)
"#;
    fs::write(&file_path, py_code).expect("write file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-078"),
        "Anchored regex match guard should sanitize command injection, but got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_javascript_regex_test_guard_sanitizes() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("regex_js.js");
    let js_code = r#"
const child_process = require('child_process');

function handleRequest(userCmd) {
    if (/^[a-zA-Z0-9_-]+$/.test(userCmd)) {
        child_process.exec(userCmd);
    }
}
"#;
    fs::write(&file_path, js_code).expect("write file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-078"),
        "JS RegExp.test guard should sanitize taint, but got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_flawed_replace_retains_cwe022_path_traversal() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("flawed_replace.py");
    let py_code = r#"
def read_file(filename):
    # Naive single-pass replace can be bypassed with "....//" -> "../"
    sanitized = filename.replace("../", "")
    with open(sanitized, "r") as f:
        return f.read()
"#;
    fs::write(&file_path, py_code).expect("write file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-022"),
        "Flawed single-pass replace must retain CWE-022 taint and be flagged, but got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_python_allowlist_negative_guard_exit_sanitizes() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("negative_guard.py");
    let py_code = r#"
import os

ALLOWED_COMMANDS = ["status", "health", "metrics"]

def handle_request(user_cmd):
    if user_cmd not in ALLOWED_COMMANDS:
        return
    os.system(user_cmd)
"#;
    fs::write(&file_path, py_code).expect("write file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-078"),
        "Allowlist negative guard with return should sanitize fallthrough, but got {:?}",
        outcome.sarif
    );
}

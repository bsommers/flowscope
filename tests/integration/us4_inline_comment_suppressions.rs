//! Wave 3 Precision Tests: Inline comment suppressions (`# flowscope: ignore`, `# noqa: CWE-###`, `# nosec`).

#[path = "../common/mod.rs"]
mod common;

use common::run_scan;
use std::fs;

#[test]
fn test_inline_comment_suppression_specific_cwe() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_comment_suppress_spec_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let test_file = temp_dir.join("suppress_sqli.py");
    let code = r#"
import sqlite3

def run_audited_query(user_id):
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = " + user_id)  # flowscope: ignore[CWE-089]
"#;
    fs::write(&test_file, code).expect("write test file");

    let outcome = run_scan(&[&test_file]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.is_empty(),
        "inline comment `# flowscope: ignore[CWE-089]` should suppress SQLi alert, got: {results:?}"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_inline_comment_suppression_catchall_and_noqa() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_comment_suppress_noqa_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let test_file = temp_dir.join("suppress_noqa.py");
    let code = r#"
import os

def run_audited_cmd(user_arg):
    # flowscope: ignore
    os.system("echo " + user_arg)

def run_noqa_cmd(user_arg):
    os.system("echo " + user_arg)  # noqa: CWE-078
"#;
    fs::write(&test_file, code).expect("write test file");

    let outcome = run_scan(&[&test_file]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.is_empty(),
        "inline `# flowscope: ignore` and `# noqa: CWE-078` should suppress alerts, got: {results:?}"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_inline_comment_unrelated_cwe_not_suppressed() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_comment_unrelated_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let test_file = temp_dir.join("unrelated_cwe.py");
    let code = r#"
import os

def run_cmd(user_arg):
    # Comment specifies CWE-089 (SQLi) but vulnerability is CWE-078 (Command Injection)
    os.system("echo " + user_arg)  # flowscope: ignore[CWE-089]
"#;
    fs::write(&test_file, code).expect("write test file");

    let outcome = run_scan(&[&test_file]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(
        results.len(),
        1,
        "suppression for CWE-089 must NOT suppress CWE-078 finding, got: {results:?}"
    );
    assert_eq!(results[0]["ruleId"], "CWE-078");

    let _ = fs::remove_dir_all(&temp_dir);
}

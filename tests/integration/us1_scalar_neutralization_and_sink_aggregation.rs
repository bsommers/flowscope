//! Wave 1 Precision Tests: Scalar type neutralization, path sanitizers, and SARIF sink aggregation.

#[path = "../common/mod.rs"]
mod common;

use common::run_scan;
use std::fs;

#[test]
fn test_scalar_cast_neutralizes_sqli_and_cmdi() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_scalar_neut_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let test_file = temp_dir.join("scalar_safe.py");
    let code = r#"
import os
import sqlite3

def handle_user_request(raw_id, raw_count):
    # int() and float() neutralize command and SQL injection
    safe_id = int(raw_id)
    safe_count = float(raw_count)
    
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM items WHERE id = {safe_id} AND count = {safe_count}")
    
    os.system(f"echo Count is {safe_count}")
"#;
    fs::write(&test_file, code).expect("write test file");

    let outcome = run_scan(&[&test_file]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.is_empty(),
        "scalar cast via int() and float() should neutralize SQLi and CmdI, got: {results:?}"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_path_sanitizers_neutralize_path_traversal() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_path_sanitizer_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let test_file = temp_dir.join("path_safe.py");
    let code = r#"
import os

def read_upload(user_filename):
    safe_name = os.path.basename(user_filename)
    with open(f"/var/uploads/{safe_name}", "r") as f:
        return f.read()
"#;
    fs::write(&test_file, code).expect("write test file");

    let outcome = run_scan(&[&test_file]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.is_empty(),
        "os.path.basename should neutralize CWE-022, got: {results:?}"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_multi_path_sink_aggregation() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_sink_agg_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let test_file = temp_dir.join("multi_path.py");
    let code = r#"
import os

def execute_command(a, b, flag):
    if flag:
        cmd = a
    else:
        cmd = b
    os.system(cmd)
"#;
    fs::write(&test_file, code).expect("write test file");

    let outcome = run_scan(&[&test_file]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(
        results.len(),
        1,
        "multiple paths to the exact same sink line should aggregate into 1 result, got: {results:?}"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

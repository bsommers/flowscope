//! Wave 3 Precision Tests: Field-sensitive dictionary and subscript taint tracking.

#[path = "../common/mod.rs"]
mod common;

use common::run_scan;
use std::fs;

#[test]
fn test_field_sensitive_dict_untainted_key_emits_no_finding() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_field_sens_safe_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let test_file = temp_dir.join("dict_safe.py");
    let code = r#"
import os
import sqlite3

def handle_request(user_input):
    # Dictionary contains both untrusted and safe keys
    payload = {
        "user_query": user_input,
        "safe_table": "public_users"
    }
    
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    # Accessing safe_table should NOT carry taint from user_query
    cursor.execute("SELECT * FROM " + payload["safe_table"])
"#;
    fs::write(&test_file, code).expect("write test file");

    let outcome = run_scan(&[&test_file]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.is_empty(),
        "accessing untainted dict key should not trigger SQLi finding, got: {results:?}"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_field_sensitive_dict_tainted_key_emits_finding() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_field_sens_vuln_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let test_file = temp_dir.join("dict_vuln.py");
    let code = r#"
import os
import sqlite3

def handle_request(user_input):
    payload = {
        "user_query": user_input,
        "safe_table": "public_users"
    }
    
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    # Accessing user_query MUST trigger SQLi finding
    cursor.execute("SELECT * FROM users WHERE name = " + payload["user_query"])
"#;
    fs::write(&test_file, code).expect("write test file");

    let outcome = run_scan(&[&test_file]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(
        results.len(),
        1,
        "accessing tainted dict key must trigger finding, got: {results:?}"
    );
    assert_eq!(results[0]["ruleId"], "CWE-089");

    let _ = fs::remove_dir_all(&temp_dir);
}

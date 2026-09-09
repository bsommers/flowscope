//! Wave 3 Precision Tests: Context-sensitive summary specialization for constant arguments/flags.

#[path = "../common/mod.rs"]
mod common;

use common::run_scan;
use std::fs;

#[test]
fn test_constant_flag_sanitizer_branch_neutralizes_taint() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_ctx_sens_flag_safe_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let test_file = temp_dir.join("flag_safe.py");
    let code = r#"
import os
import shlex

def sanitize_and_format(raw_cmd, do_escape=False):
    if do_escape:
        return shlex.quote(raw_cmd)
    return raw_cmd

def run_user_cmd(user_arg):
    # Pass literal True to activate sanitizer branch
    safe_arg = sanitize_and_format(user_arg, True)
    os.system("echo " + safe_arg)
"#;
    fs::write(&test_file, code).expect("write test file");

    let outcome = run_scan(&[&test_file]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.is_empty(),
        "calling helper with do_escape=True should neutralize command injection taint, got: {results:?}"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_constant_flag_false_preserves_taint() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_ctx_sens_flag_vuln_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let test_file = temp_dir.join("flag_vuln.py");
    let code = r#"
import os
import shlex

def sanitize_and_format(raw_cmd, do_escape=False):
    if do_escape:
        return shlex.quote(raw_cmd)
    return raw_cmd

def run_user_cmd(user_arg):
    # Pass literal False: no sanitization occurs
    unsafe_arg = sanitize_and_format(user_arg, False)
    os.system("echo " + unsafe_arg)
"#;
    fs::write(&test_file, code).expect("write test file");

    let outcome = run_scan(&[&test_file]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(
        results.len(),
        1,
        "calling helper with do_escape=False must preserve taint and trigger CWE-078, got: {results:?}"
    );
    assert_eq!(results[0]["ruleId"], "CWE-078");

    let _ = fs::remove_dir_all(&temp_dir);
}

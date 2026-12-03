//! Wave 3 Precision Tests: Baseline suppression mode (`--baseline <sarif_file>`).

#[path = "../common/mod.rs"]
mod common;

use common::run_raw;
use std::fs;

#[test]
fn test_baseline_suppression_filters_known_findings() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_baseline_suppress_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let test_file = temp_dir.join("vuln.py");
    let code = r#"
import os

def run_cmd(user_arg):
    os.system("echo " + user_arg)
"#;
    fs::write(&test_file, code).expect("write test file");

    let baseline_sarif_file = temp_dir.join("baseline.sarif.json");

    // 1. First run to generate baseline SARIF
    let initial_run = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        test_file.to_str().unwrap(),
        "--output",
        baseline_sarif_file.to_str().unwrap(),
    ]);
    assert_eq!(initial_run.exit_code, 0);
    assert!(baseline_sarif_file.exists());

    // 2. Second scan with --baseline and --fail-on-findings
    // Since the finding exists in the baseline, it is suppressed and does not fail CI
    let baseline_run = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        test_file.to_str().unwrap(),
        "--baseline",
        baseline_sarif_file.to_str().unwrap(),
        "--fail-on-findings",
    ]);
    assert_eq!(
        baseline_run.exit_code, 0,
        "scan with matching baseline must exit 0 even with --fail-on-findings, stderr: {}",
        baseline_run.stderr
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_baseline_suppression_detects_new_findings() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_baseline_new_findings_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let file_a = temp_dir.join("vuln_a.py");
    let code_a = r#"
import os
def run_cmd(user_arg):
    os.system("echo " + user_arg)
"#;
    fs::write(&file_a, code_a).expect("write file a");

    let baseline_sarif_file = temp_dir.join("baseline.sarif.json");

    // 1. Generate baseline from file A only
    let initial_run = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        file_a.to_str().unwrap(),
        "--output",
        baseline_sarif_file.to_str().unwrap(),
    ]);
    assert_eq!(initial_run.exit_code, 0);

    // 2. Add file B with a new vulnerability
    let file_b = temp_dir.join("vuln_b.py");
    let code_b = r#"
import sqlite3
def run_query(user_id):
    conn = sqlite3.connect("db.sqlite")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = " + user_id)
"#;
    fs::write(&file_b, code_b).expect("write file b");

    // 3. Run scan with --baseline and --fail-on-findings
    // File B's finding is new (not in baseline), so it must fail with exit code 1
    let new_run = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        file_a.to_str().unwrap(),
        file_b.to_str().unwrap(),
        "--baseline",
        baseline_sarif_file.to_str().unwrap(),
        "--fail-on-findings",
    ]);
    assert_eq!(
        new_run.exit_code, 1,
        "scan with newly introduced finding not in baseline must exit 1 with --fail-on-findings"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

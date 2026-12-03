//! Phase 16 (specs/016-interactive-html-dashboard):
//! Native interactive HTML security dashboard rendering tests.

#[path = "../common/mod.rs"]
mod common;

use common::run_raw;
use std::fs;

#[test]
fn test_html_dashboard_scan_format_html_stdout() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_html_stdout_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let vuln_file = temp_dir.join("app.py");
    let vuln_code = r#"import os

def ping_server(host):
    os.system(host)
"#;
    fs::write(&vuln_file, vuln_code).expect("write vuln file");

    let outcome = run_raw(&["scan", "--source-mode", "all-params", vuln_file.to_str().unwrap(), "--format", "html"]);
    assert_eq!(
        outcome.exit_code, 0,
        "scan should exit 0: {}",
        outcome.stderr
    );
    assert!(
        outcome.stdout.contains("<!DOCTYPE html>"),
        "stdout must contain DOCTYPE html"
    );
    assert!(
        outcome.stdout.contains("flowscope"),
        "stdout must contain brand"
    );
    assert!(
        outcome.stdout.contains("CWE-078"),
        "stdout must mention CWE-078"
    );
    assert!(
        outcome.stdout.contains("OS Command Injection"),
        "stdout must include CWE name"
    );
    assert!(
        outcome.stdout.contains("Taint Dataflow Provenance Trace"),
        "stdout must include dataflow stepper"
    );
    assert!(
        outcome.stdout.contains("ping_server"),
        "stdout must include function name"
    );
}

#[test]
fn test_html_dashboard_scan_format_html_output_file() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_html_file_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let vuln_file = temp_dir.join("db.py");
    let vuln_code = r#"import sqlite3

def find_user(cursor, user_id):
    query = "SELECT * FROM users WHERE id = '" + user_id + "'"
    cursor.execute(query)
"#;
    fs::write(&vuln_file, vuln_code).expect("write vuln file");

    let html_out = temp_dir.join("dashboard.html");
    let outcome = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        vuln_file.to_str().unwrap(),
        "--format",
        "html",
        "--output",
        html_out.to_str().unwrap(),
    ]);
    assert_eq!(
        outcome.exit_code, 0,
        "scan should exit 0: {}",
        outcome.stderr
    );
    assert!(html_out.exists(), "dashboard.html must be written to disk");

    let content = fs::read_to_string(&html_out).expect("read dashboard.html");
    assert!(content.contains("<!DOCTYPE html>"));
    assert!(content.contains("CWE-089"));
    assert!(content.contains("SQL Injection"));
    assert!(content.contains("Total Findings"));
    assert!(content.contains("timeline"));
}

#[test]
fn test_html_dashboard_report_subcommand_from_sarif() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_html_report_subcmd_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let vuln_file = temp_dir.join("reader.py");
    let vuln_code = r#"def read_file(path):
    with open(path) as f:
        return f.read()
"#;
    fs::write(&vuln_file, vuln_code).expect("write vuln file");

    let sarif_out = temp_dir.join("findings.sarif");
    let scan_res = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        vuln_file.to_str().unwrap(),
        "--output",
        sarif_out.to_str().unwrap(),
    ]);
    assert_eq!(scan_res.exit_code, 0, "scan to sarif must succeed");
    assert!(sarif_out.exists(), "sarif file must exist");

    let html_out = temp_dir.join("sarif_report.html");
    let report_res = run_raw(&[
        "report",
        sarif_out.to_str().unwrap(),
        "--format",
        "html",
        "--output",
        html_out.to_str().unwrap(),
    ]);
    assert_eq!(
        report_res.exit_code, 0,
        "report command must succeed: {}",
        report_res.stderr
    );
    assert!(html_out.exists(), "rendered html file must exist");

    let content = fs::read_to_string(&html_out).expect("read html report");
    assert!(content.contains("<!DOCTYPE html>"));
    assert!(content.contains("CWE-022"));
    assert!(content.contains("Path Traversal"));
    assert!(content.contains("read_file"));
}

#[test]
fn test_html_dashboard_clean_scan_renders_clean_hero() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_html_clean_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let safe_file = temp_dir.join("safe.py");
    let safe_code = r#"def add(a: int, b: int) -> int:
    return a + b
"#;
    fs::write(&safe_file, safe_code).expect("write safe file");

    let outcome = run_raw(&["scan", "--source-mode", "all-params", safe_file.to_str().unwrap(), "--format", "html"]);
    assert_eq!(outcome.exit_code, 0);
    assert!(
        outcome
            .stdout
            .contains("Clean Scan! No Vulnerabilities Found"),
        "clean scan should display clean hero message: {}",
        outcome.stdout
    );
    assert!(
        outcome.stdout.contains("No vulnerabilities detected"),
        "clean scan should show 0 findings status"
    );
}

#[test]
fn test_html_dashboard_zero_external_network_dependencies() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_html_airgap_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let vuln_file = temp_dir.join("exec.py");
    let vuln_code = r#"def run_cmd(c):
    import os
    os.system(c)
"#;
    fs::write(&vuln_file, vuln_code).expect("write file");

    let outcome = run_raw(&["scan", "--source-mode", "all-params", vuln_file.to_str().unwrap(), "--format", "html"]);
    let html = outcome.stdout;

    // Check that there are NO external <script src="http..."> or <link href="http...">
    assert!(
        !html.contains("<script src="),
        "HTML dashboard must not load external scripts"
    );
    assert!(
        !html.contains("<link rel=\"stylesheet\" href=\"http"),
        "HTML dashboard must not load external stylesheets"
    );
    assert!(
        html.contains("<style>"),
        "CSS must be inlined for offline airgap support"
    );
    assert!(
        html.contains("<script>"),
        "JS must be inlined for offline airgap support"
    );
}

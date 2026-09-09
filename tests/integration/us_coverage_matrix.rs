//! Phase 17: Coverage Matrix & Vulnerability Map Integration Tests.

#[path = "../common/mod.rs"]
mod common;

use common::run_raw;
use std::fs;

#[test]
fn test_coverage_markdown_stdout() {
    let outcome = run_raw(&["coverage", "--format", "markdown"]);
    assert_eq!(
        outcome.exit_code, 0,
        "coverage should exit 0: {}",
        outcome.stderr
    );
    let stdout = outcome.stdout;

    assert!(stdout.contains("# Flowscope Security Coverage Matrix"));
    assert!(stdout.contains("CWE-089"));
    assert!(stdout.contains("SQL Injection"));
    assert!(stdout.contains("CWE-078"));
    assert!(stdout.contains("OS Command Injection"));
    assert!(stdout.contains("CWE-022"));
    assert!(stdout.contains("CWE-352"));
    assert!(stdout.contains("CWE-862"));
    assert!(stdout.contains("Python"));
    assert!(stdout.contains("CAPEC-66"));
    assert!(stdout.contains("T1190"));
}

#[test]
fn test_coverage_json_stdout() {
    let outcome = run_raw(&["coverage", "--format", "json"]);
    assert_eq!(
        outcome.exit_code, 0,
        "coverage should exit 0: {}",
        outcome.stderr
    );
    let stdout = outcome.stdout;

    let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid json");
    assert!(v.get("total_cwes").and_then(|c| c.as_u64()).unwrap_or(0) >= 10);
    assert!(v.get("total_rules").and_then(|r| r.as_u64()).unwrap_or(0) >= 30);
    assert!(v.get("languages").and_then(|l| l.as_array()).is_some());
    assert!(v.get("cwe_entries").and_then(|e| e.as_array()).is_some());
}

#[test]
fn test_coverage_html_output_file() {
    let temp_dir = std::env::temp_dir().join(format!("flowscope_test_cov_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);
    let out_file = temp_dir.join("coverage_out.html");

    let outcome = run_raw(&[
        "coverage",
        "--format",
        "html",
        "--output",
        out_file.to_str().unwrap(),
    ]);

    assert_eq!(
        outcome.exit_code, 0,
        "coverage should exit 0: {}",
        outcome.stderr
    );
    assert!(out_file.exists());

    let content = fs::read_to_string(&out_file).expect("readable html file");
    assert!(content.contains("<!DOCTYPE html>"));
    assert!(content.contains("flowscope Coverage Matrix"));
    assert!(content.contains("heatmap-table"));
    assert!(content.contains("catalog-table"));
    assert!(content.contains("cwe-id-badge"));
    assert!(content.contains("CWE-089"));
    assert!(content.contains("SQL Injection"));

    // Verify 100% self-contained & air-gapped
    assert!(!content.contains("http://"));
    assert!(!content.contains("https://cdn"));
    assert!(!content.contains("https://cdnjs"));
    assert!(!content.contains("https://unpkg"));

    let _ = fs::remove_file(out_file);
    let _ = fs::remove_dir(temp_dir);
}

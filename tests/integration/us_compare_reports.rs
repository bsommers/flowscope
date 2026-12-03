//! Phase 17: Multi-Scanner Benchmark & Comparison Engine Integration Tests.

#[path = "../common/mod.rs"]
mod common;

use common::run_raw;
use std::fs;

#[test]
fn test_cli_compare_markdown_stdout() {
    let outcome = run_raw(&["compare", "--format", "markdown"]);
    assert_eq!(
        outcome.exit_code, 0,
        "compare should exit 0: {}",
        outcome.stderr
    );
    let stdout = outcome.stdout;

    assert!(stdout.contains("# Flowscope vs. Multi-Scanner Benchmark Suite"));
    assert!(stdout.contains("## 1. Overall Recall, Precision & Speed Matrix"));
    assert!(stdout.contains("## 2. Analysis Depth: Recall by Sample Shape"));
    assert!(stdout.contains("| **Flowscope**"));
    assert!(stdout.contains("| **Bearer CLI**"));
    assert!(stdout.contains("| **Bandit**"));
    assert!(stdout.contains("| **Semgrep**"));
    assert!(stdout.contains("| **GitHub CodeQL**"));
    assert!(stdout.contains("| **gosec**"));
    assert!(stdout.contains("| **flawfinder**"));
}

#[test]
fn test_cli_compare_json_stdout() {
    let outcome = run_raw(&["compare", "--format", "json"]);
    assert_eq!(
        outcome.exit_code, 0,
        "compare should exit 0: {}",
        outcome.stderr
    );
    let stdout = outcome.stdout;

    let val: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert!(val.get("entries").and_then(|e| e.as_array()).is_some());
    assert!(
        val.get("depth_resilience")
            .and_then(|d| d.as_array())
            .is_some()
    );

    let entries = val["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 15);
    let depth = val["depth_resilience"].as_array().unwrap();
    assert_eq!(depth.len(), 8);
}

#[test]
fn test_cli_compare_html_stdout() {
    let outcome = run_raw(&["compare", "--format", "html"]);
    assert_eq!(
        outcome.exit_code, 0,
        "compare should exit 0: {}",
        outcome.stderr
    );
    let stdout = outcome.stdout;

    assert!(stdout.contains("<!DOCTYPE html>"));
    assert!(stdout.contains("flowscope Benchmark & Comparison Suite"));
    assert!(stdout.contains("Precision vs. Recall Scatter Plot"));
    assert!(stdout.contains("Depth Resilience (Recall by Structural Distance)"));
    assert!(stdout.contains("Execution Latency & Speed Comparison"));
    assert!(stdout.contains("filterBenchmarkTable"));
}

#[test]
fn test_cli_compare_html_to_file() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_bench_test_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);
    let out_file = temp_dir.join("bench_report.html");

    let outcome = run_raw(&[
        "compare",
        "--format",
        "html",
        "--output",
        out_file.to_str().unwrap(),
    ]);
    assert_eq!(
        outcome.exit_code, 0,
        "compare should exit 0: {}",
        outcome.stderr
    );
    assert!(out_file.exists());

    let content = fs::read_to_string(&out_file).expect("readable file");
    assert!(content.contains("<!DOCTYPE html>"));
    assert!(content.contains("flowscope Benchmark & Comparison Suite"));
    assert!(content.contains("<svg viewBox=\"0 0 540 320\""));

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_cli_scan_emits_3_tab_html_dashboard() {
    let temp_dir = std::env::temp_dir().join(format!("flowscope_tab_test_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);
    let py_file = temp_dir.join("vuln.py");
    fs::write(
        &py_file,
        r#"
import os

def entry(req):
    cmd = req.get("cmd")
    os.system(cmd)
"#,
    )
    .expect("write python file");

    let html_out = temp_dir.join("dashboard.html");

    let outcome = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        py_file.to_str().unwrap(),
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
    assert!(html_out.exists());

    let content = fs::read_to_string(&html_out).expect("readable html");
    assert!(content.contains("<!DOCTYPE html>"));
    assert!(content.contains("Findings Explorer"));
    assert!(content.contains("Coverage Matrix"));
    assert!(content.contains("Benchmark Comparison"));
    assert!(content.contains("id=\"findingsTab\""));
    assert!(content.contains("id=\"coverageTab\""));
    assert!(content.contains("id=\"compareTab\""));
    assert!(content.contains("switchTab('findingsTab'"));
    assert!(content.contains("switchTab('coverageTab'"));
    assert!(content.contains("switchTab('compareTab'"));

    let _ = fs::remove_dir_all(&temp_dir);
}

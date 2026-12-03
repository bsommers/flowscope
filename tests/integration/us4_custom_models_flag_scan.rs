//! Phase 8 (specs/014-declarative-framework-schema), User Story 4:
//! Explicit `--models-dir` and `--model` flags on `flowscope scan`.

#[path = "../common/mod.rs"]
mod common;

use common::run_raw;
use serde_json::Value;
use std::fs;

#[test]
fn test_scan_with_explicit_model_flag() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_model_flag_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    // 1. External model file in separate folder
    let model_file = temp_dir.join("external_model.yaml");
    let model_yaml = r#"
name: "external-pack"
version: "1.0.0"
framework: "external"

rules:
  - cwe_id: "CWE-078"
    kind: "sink"
    pattern:
      call: "external.run_cmd"
    description: "External run_cmd sink"
"#;
    fs::write(&model_file, model_yaml).expect("write model file");

    // 2. Target Python code
    let code_file = temp_dir.join("app.py");
    let code = r#"
import external

def run_user_cmd(cmd):
    external.run_cmd(cmd)
"#;
    fs::write(&code_file, code).expect("write app.py");

    // Run scan passing --model <model_file>
    let outcome = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        code_file.to_str().unwrap(),
        "--model",
        model_file.to_str().unwrap(),
    ]);
    assert_eq!(outcome.exit_code, 0);

    let sarif: Value = serde_json::from_str(&outcome.stdout).expect("valid SARIF JSON");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.iter().any(|r| r["ruleId"] == "CWE-078"),
        "expected CWE-078 finding with --model flag, got: {sarif:?}"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_scan_with_explicit_models_dir_flag() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_models_dir_flag_{}",
        std::process::id()
    ));
    let models_dir = temp_dir.join("custom_packs");
    let src_dir = temp_dir.join("src");
    let _ = fs::create_dir_all(&models_dir);
    let _ = fs::create_dir_all(&src_dir);

    let model_file = models_dir.join("ssrf_pack.yaml");
    let model_yaml = r#"
name: "ssrf-pack"
version: "1.0.0"
framework: "http_client"

rules:
  - cwe_id: "CWE-918"
    kind: "sink"
    pattern:
      call: "custom_http.fetch_url"
    description: "Custom HTTP client fetch sink"
"#;
    fs::write(&model_file, model_yaml).expect("write model file");

    let code_file = src_dir.join("crawler.py");
    let code = r#"
import custom_http

def crawl(target_url):
    custom_http.fetch_url(target_url)
"#;
    fs::write(&code_file, code).expect("write crawler.py");

    let outcome = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        src_dir.to_str().unwrap(),
        "--models-dir",
        models_dir.to_str().unwrap(),
    ]);
    assert_eq!(outcome.exit_code, 0);

    let sarif: Value = serde_json::from_str(&outcome.stdout).expect("valid SARIF JSON");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.iter().any(|r| r["ruleId"] == "CWE-918"),
        "expected CWE-918 SSRF finding with --models-dir flag, got: {sarif:?}"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

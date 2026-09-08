//! Phase 8 (specs/014-declarative-framework-schema), User Story 3:
//! Inspecting active framework models with `flowscope model list`.

#[path = "../common/mod.rs"]
mod common;

use common::run_raw;
use serde_json::Value;
use std::fs;

#[test]
fn test_model_list_table_output() {
    let outcome = run_raw(&["model", "list"]);
    assert_eq!(
        outcome.exit_code, 0,
        "expected exit code 0 for model list, got: {}",
        outcome.exit_code
    );
    assert!(
        outcome.stdout.contains("MODEL NAME"),
        "stdout should contain table header: {}",
        outcome.stdout
    );
    assert!(
        outcome.stdout.contains("flowscope-builtin-python"),
        "stdout should list built-in Python models: {}",
        outcome.stdout
    );
    assert!(
        outcome.stdout.contains("Total Models:"),
        "stdout should include total models count: {}",
        outcome.stdout
    );
}

#[test]
fn test_model_list_json_output() {
    let outcome = run_raw(&["model", "list", "--format", "json"]);
    assert_eq!(
        outcome.exit_code, 0,
        "expected exit code 0 for model list --format json, got: {}",
        outcome.exit_code
    );

    let parsed: Value = serde_json::from_str(&outcome.stdout)
        .expect("model list --format json should return valid JSON array");
    let arr = parsed.as_array().expect("JSON root should be an array");
    assert!(
        !arr.is_empty(),
        "model list should contain at least 1 model"
    );

    let builtin = arr
        .iter()
        .find(|m| m["name"] == "flowscope-builtin-python")
        .expect("should contain flowscope-builtin-python");
    assert_eq!(builtin["framework"], "python-core");
    assert!(builtin["rules_count"].as_u64().unwrap() > 0);
}

#[test]
fn test_model_list_with_custom_models_dir() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_model_list_custom_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let custom_model = temp_dir.join("my_pack.yaml");
    fs::write(
        &custom_model,
        r#"
name: "my-custom-library"
version: "3.0.0"
framework: "custom_lib"
description: "Custom library models"
rules:
  - cwe_id: "CWE-078"
    kind: "sink"
    pattern:
      call: "custom_lib.exec"
    description: "Exec sink"
"#,
    )
    .unwrap();

    let outcome = run_raw(&[
        "model",
        "list",
        "--models-dir",
        temp_dir.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(outcome.exit_code, 0);

    let parsed: Value = serde_json::from_str(&outcome.stdout).expect("valid JSON");
    let arr = parsed.as_array().unwrap();
    let custom = arr
        .iter()
        .find(|m| m["name"] == "my-custom-library")
        .expect("custom library should be in list output");
    assert_eq!(custom["version"], "3.0.0");
    assert_eq!(custom["rules_count"], 1);

    let _ = fs::remove_dir_all(&temp_dir);
}

//! Phase 8 (specs/014-declarative-framework-schema), User Story 1:
//! Pre-flight validation CLI (`flowscope model validate <path>...`).

#[path = "../common/mod.rs"]
mod common;

use common::run_raw;
use std::fs;

#[test]
fn test_validate_valid_framework_model() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_model_val_valid_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let model_file = temp_dir.join("valid_model.yaml");
    let model_yaml = r#"
name: "enterprise-framework"
version: "2.1.0"
framework: "enterprise"
description: "Enterprise security model pack"

rules:
  - cwe_id: "CWE-089"
    kind: "sink"
    pattern:
      call: "enterprise.db.raw_sql"
    description: "Raw SQL query sink in enterprise framework"

  - cwe_id: "CWE-078"
    kind: "source"
    pattern:
      parameter: "request.payload"
    description: "Enterprise request payload"

invariants:
  - cwe_id: "CWE-862"
    description: "Sensitive deletion without authorization"
    target_action:
      call: "enterprise.admin.purge_records"
    required_guards:
      - decorator: "require_admin"
      - call: "auth.check_superadmin"

task_queues:
  dispatch_methods:
    - "async_dispatch"
  queue_methods:
    - "enqueue_job"
"#;
    fs::write(&model_file, model_yaml).expect("write model file");

    let outcome = run_raw(&["model", "validate", model_file.to_str().unwrap()]);
    assert_eq!(
        outcome.exit_code, 0,
        "expected exit code 0 for valid model, got: {}",
        outcome.exit_code
    );
    assert!(
        outcome
            .stdout
            .contains("valid model 'enterprise-framework'"),
        "stdout should report valid model: {}",
        outcome.stdout
    );
    assert!(
        outcome
            .stdout
            .contains("All 1 model file(s) passed validation"),
        "stdout should confirm pass: {}",
        outcome.stdout
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_validate_invalid_cwe_id_errors() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_model_val_bad_cwe_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let model_file = temp_dir.join("bad_cwe.yaml");
    let model_yaml = r#"
name: "bad-model"
version: "1.0.0"
framework: "custom"

rules:
  - cwe_id: "BAD_CWE_123"
    kind: "sink"
    pattern:
      call: "db.execute"
    description: "Bad CWE format"
"#;
    fs::write(&model_file, model_yaml).expect("write model file");

    let outcome = run_raw(&["model", "validate", model_file.to_str().unwrap()]);
    assert_eq!(
        outcome.exit_code, 1,
        "expected exit code 1 for invalid CWE, got: {}",
        outcome.exit_code
    );
    assert!(
        outcome
            .stderr
            .contains("invalid CWE identifier 'BAD_CWE_123'"),
        "stderr should highlight invalid CWE: {}",
        outcome.stderr
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_validate_empty_guards_errors() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_model_val_empty_guards_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let model_file = temp_dir.join("empty_guards.yaml");
    let model_yaml = r#"
name: "bad-invariant"
version: "1.0.0"
framework: "custom"

invariants:
  - cwe_id: "CWE-862"
    description: "Invariant with no guards"
    target_action:
      call: "dangerous_op"
    required_guards: []
"#;
    fs::write(&model_file, model_yaml).expect("write model file");

    let outcome = run_raw(&["model", "validate", model_file.to_str().unwrap()]);
    assert_eq!(
        outcome.exit_code, 1,
        "expected exit code 1 for empty required_guards, got: {}",
        outcome.exit_code
    );
    assert!(
        outcome
            .stderr
            .contains("invariant rule must specify at least one required guard"),
        "stderr should report missing guards: {}",
        outcome.stderr
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_validate_directory_recursively() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_model_val_dir_{}",
        std::process::id()
    ));
    let subdir = temp_dir.join("models");
    let _ = fs::create_dir_all(&subdir);

    let m1 = subdir.join("m1.yaml");
    fs::write(
        &m1,
        r#"
name: "m1"
version: "1.0.0"
framework: "custom"
rules:
  - cwe_id: "CWE-089"
    kind: "sink"
    pattern:
      call: "m1.sink"
    description: "M1 SQL sink"
"#,
    )
    .unwrap();

    let m2 = subdir.join("m2.yaml");
    fs::write(
        &m2,
        r#"
name: "m2"
version: "1.0.0"
framework: "custom"
rules:
  - cwe_id: "CWE-078"
    kind: "sink"
    pattern:
      call: "m2.sink"
    description: "M2 Command sink"
"#,
    )
    .unwrap();

    let outcome = run_raw(&["model", "validate", temp_dir.to_str().unwrap()]);
    assert_eq!(
        outcome.exit_code, 0,
        "expected exit code 0 for directory validation, got: {}",
        outcome.exit_code
    );
    assert!(
        outcome
            .stdout
            .contains("All 2 model file(s) passed validation"),
        "stdout should confirm 2 passed models: {}",
        outcome.stdout
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

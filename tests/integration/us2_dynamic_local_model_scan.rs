//! Phase 8 (specs/014-declarative-framework-schema), User Story 2:
//! Scanning with dynamic project-local model packs in `.flowscope/models/*.yaml`.

#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn test_local_model_pack_custom_sink_detection() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_local_models_{}",
        std::process::id()
    ));
    let models_dir = temp_dir.join(".flowscope").join("models");
    let _ = fs::create_dir_all(&models_dir);

    // 1. Author custom model pack
    let custom_model_yaml = r#"
name: "custom-internal-orm"
version: "1.0.0"
framework: "custom_orm"
description: "Internal company ORM security models"

rules:
  - cwe_id: "CWE-089"
    kind: "sink"
    pattern:
      call: "custom_orm.raw_execute"
    description: "Custom ORM raw SQL sink"

  - cwe_id: "CWE-089"
    kind: "sanitizer"
    pattern:
      call: "custom_orm.safe_escape"
    description: "Custom ORM parameter escaping"
"#;
    fs::write(models_dir.join("orm.yaml"), custom_model_yaml).expect("write orm.yaml");

    // 2. Vulnerable code calling custom sink
    let vuln_py = temp_dir.join("vuln.py");
    let vuln_code = r#"
import custom_orm

def handle_request(user_input):
    custom_orm.raw_execute(user_input)
"#;
    fs::write(&vuln_py, vuln_code).expect("write vuln.py");

    // 3. Sanitized code calling custom sanitizer
    let safe_py = temp_dir.join("safe.py");
    let safe_code = r#"
import custom_orm

def handle_request_safe(user_input):
    clean = custom_orm.safe_escape(user_input)
    custom_orm.raw_execute(clean)
"#;
    fs::write(&safe_py, safe_code).expect("write safe.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-089"),
        "expected CWE-089 finding from dynamically loaded local model pack, got: {:?}",
        outcome.sarif
    );

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let vuln_finding = results
        .iter()
        .find(|r| {
            r["ruleId"] == "CWE-089"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("handle_request"))
        });
    assert!(
        vuln_finding.is_some(),
        "expected finding for vulnerable function calling custom sink"
    );

    let safe_finding = results
        .iter()
        .find(|r| {
            r["ruleId"] == "CWE-089"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("handle_request_safe"))
        });
    assert!(
        safe_finding.is_none(),
        "sanitized function must NOT trigger finding"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_local_model_pack_custom_task_queue_propagation() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_local_task_queue_{}",
        std::process::id()
    ));
    let models_dir = temp_dir.join(".flowscope").join("models");
    let _ = fs::create_dir_all(&models_dir);

    let queue_model_yaml = r#"
name: "internal-queue-pack"
version: "1.0.0"
framework: "internal_queue"

task_queues:
  dispatch_methods:
    - "submit_background"
"#;
    fs::write(models_dir.join("queue.yaml"), queue_model_yaml).expect("write queue.yaml");

    let tasks_py = temp_dir.join("tasks.py");
    let tasks_code = r#"
import os

def worker_task(cmd):
    os.system(cmd)
"#;
    fs::write(&tasks_py, tasks_code).expect("write tasks.py");

    let views_py = temp_dir.join("views.py");
    let views_code = r#"
import tasks

def producer_view(user_input):
    tasks.worker_task.submit_background(user_input)
"#;
    fs::write(&views_py, views_code).expect("write views.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected CWE-078 finding across custom task queue method, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

//! Phase 7 Track B (specs/013-task-queues-and-async-workers), User Story 3:
//! Sanitized and untainted task queue invocations emit no findings.
#[path = "../common/mod.rs"]
mod common;

use common::run_scan;
use std::fs;

#[test]
fn sanitized_celery_task_argument_emits_no_finding() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_celery_sanitized_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let tasks_py = temp_dir.join("tasks.py");
    let tasks_code = r#"
import os

def run_cmd(cmd):
    os.system(cmd)
"#;
    fs::write(&tasks_py, tasks_code).expect("write tasks.py");

    let views_py = temp_dir.join("views.py");
    let views_code = r#"
import shlex
from tasks import run_cmd

def view(raw_cmd):
    safe_cmd = shlex.quote(raw_cmd)
    run_cmd.delay(safe_cmd)
"#;
    fs::write(&views_py, views_code).expect("write views.py");

    let outcome = run_scan(&[&temp_dir]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let view_findings: Vec<&serde_json::Value> = results
        .iter()
        .filter(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'view'"))
        })
        .collect();
    assert!(
        view_findings.is_empty(),
        "expected 0 findings for view with sanitized Celery argument, got: {view_findings:?}"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn literal_rq_task_argument_emits_no_finding() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_rq_literal_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let tasks_py = temp_dir.join("tasks.py");
    let tasks_code = r#"
import os

def run_cmd(cmd):
    os.system(cmd)
"#;
    fs::write(&tasks_py, tasks_code).expect("write tasks.py");

    let views_py = temp_dir.join("views.py");
    let views_code = r#"
from tasks import run_cmd

def view():
    q.enqueue(run_cmd, "echo safe_constant")
"#;
    fs::write(&views_py, views_code).expect("write views.py");

    let outcome = run_scan(&[&temp_dir]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let view_findings: Vec<&serde_json::Value> = results
        .iter()
        .filter(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'view'"))
        })
        .collect();
    assert!(
        view_findings.is_empty(),
        "expected 0 findings for view with constant RQ argument, got: {view_findings:?}"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

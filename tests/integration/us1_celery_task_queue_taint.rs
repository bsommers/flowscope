//! Phase 7 Track B (specs/013-task-queues-and-async-workers), User Story 1:
//! Celery task queue taint propagation across producer views and worker tasks.
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn celery_delay_propagates_taint_to_worker_sink() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_celery_delay_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let tasks_py = temp_dir.join("tasks.py");
    let tasks_code = r#"
import os
from celery import shared_task

@shared_task
def run_system_command(cmd):
    os.system(cmd)
"#;
    fs::write(&tasks_py, tasks_code).expect("write tasks.py");

    let views_py = temp_dir.join("views.py");
    let views_code = r#"
from tasks import run_system_command

def execute_view(cmd):
    run_system_command.delay(cmd)
"#;
    fs::write(&views_py, views_code).expect("write views.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected CWE-078 finding for Celery delay task execution, got: {:?}",
        outcome.sarif
    );

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let finding = results
        .iter()
        .find(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("execute_view"))
        })
        .expect("expected CWE-078 finding in execute_view");

    let locations = finding["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();
    let files: std::collections::HashSet<&str> = locations
        .iter()
        .map(|l| {
            l["location"]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
        })
        .collect();

    assert!(
        files.iter().any(|f| f.ends_with("views.py")),
        "expected code flow step in views.py, got: {files:?}"
    );
    assert!(
        files.iter().any(|f| f.ends_with("tasks.py")),
        "expected code flow step in tasks.py, got: {files:?}"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn cross_module_celery_delay_propagates_taint() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_celery_mod_delay_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let tasks_py = temp_dir.join("tasks.py");
    let tasks_code = r#"
import os

def background_exec(payload):
    os.system(payload)
"#;
    fs::write(&tasks_py, tasks_code).expect("write tasks.py");

    let views_py = temp_dir.join("views.py");
    let views_code = r#"
import tasks

def trigger_view(request):
    payload = request.GET.get("payload")
    tasks.background_exec.delay(payload)
"#;
    fs::write(&views_py, views_code).expect("write views.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected CWE-078 finding for cross-module Celery delay, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

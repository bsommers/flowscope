//! Phase 7 Track B (specs/013-task-queues-and-async-workers), User Story 1:
//! Celery apply_async collection argument unpacking and taint propagation.
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn celery_apply_async_args_list_propagates_taint() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_celery_apply_async_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let tasks_py = temp_dir.join("tasks.py");
    let tasks_code = r#"
import os

def perform_operation(command):
    os.system(command)
"#;
    fs::write(&tasks_py, tasks_code).expect("write tasks.py");

    let views_py = temp_dir.join("views.py");
    let views_code = r#"
from tasks import perform_operation

def api_view(raw_cmd):
    perform_operation.apply_async(args=[raw_cmd])
"#;
    fs::write(&views_py, views_code).expect("write views.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected CWE-078 finding for apply_async(args=[...]), got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn celery_apply_async_tuple_propagates_taint() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_celery_apply_async_tuple_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let tasks_py = temp_dir.join("tasks.py");
    let tasks_code = r#"
import os

def perform_operation(command):
    os.system(command)
"#;
    fs::write(&tasks_py, tasks_code).expect("write tasks.py");

    let views_py = temp_dir.join("views.py");
    let views_code = r#"
from tasks import perform_operation

def api_view(raw_cmd):
    perform_operation.apply_async((raw_cmd,))
"#;
    fs::write(&views_py, views_code).expect("write views.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected CWE-078 finding for apply_async((tuple,)), got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

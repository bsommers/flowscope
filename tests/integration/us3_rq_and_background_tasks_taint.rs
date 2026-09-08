//! Phase 7 Track B (specs/013-task-queues-and-async-workers), User Story 2:
//! RQ (Redis Queue) and FastAPI BackgroundTasks taint propagation.
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn rq_enqueue_propagates_taint_to_worker_sink() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_rq_enqueue_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let tasks_py = temp_dir.join("tasks.py");
    let tasks_code = r#"
import os

def process_item(item_id):
    os.system(item_id)
"#;
    fs::write(&tasks_py, tasks_code).expect("write tasks.py");

    let views_py = temp_dir.join("views.py");
    let views_code = r#"
from tasks import process_item

def handle_order(raw_id):
    q.enqueue(process_item, raw_id)
"#;
    fs::write(&views_py, views_code).expect("write views.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected CWE-078 finding for RQ queue.enqueue, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn fastapi_background_tasks_propagates_taint() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_fastapi_bg_tasks_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let tasks_py = temp_dir.join("tasks.py");
    let tasks_code = r#"
import urllib.request

def dispatch_webhook(target_url):
    urllib.request.urlopen(target_url)
"#;
    fs::write(&tasks_py, tasks_code).expect("write tasks.py");

    let api_py = temp_dir.join("api.py");
    let api_code = r#"
from fastapi import FastAPI, BackgroundTasks, Query
from tasks import dispatch_webhook

app = FastAPI()

@app.post("/webhook")
def notify(webhook_url: str = Query(...), bg: BackgroundTasks = None):
    bg.add_task(dispatch_webhook, webhook_url)
"#;
    fs::write(&api_py, api_code).expect("write api.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-918"),
        "expected CWE-918 SSRF finding for FastAPI BackgroundTasks.add_task, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

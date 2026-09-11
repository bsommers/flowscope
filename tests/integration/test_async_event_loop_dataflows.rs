#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;
use tempfile::tempdir;

#[test]
fn test_python_asyncio_create_task_propagation() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import asyncio
import os

async def worker(cmd):
    os.system(cmd)

async def handler(user_input):
    asyncio.create_task(worker(user_input))
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "Expected CWE-078 finding through asyncio.create_task, got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_python_asyncio_gather_propagation() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("gather.py");
    let py_code = r#"
import asyncio
import os

async def execute_task(command):
    os.system(command)

async def main(raw_cmd):
    await asyncio.gather(execute_task(raw_cmd))
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "Expected CWE-078 finding through asyncio.gather, got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_javascript_promise_then_propagation() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("server.js");
    let js_code = r#"
const child_process = require('child_process');

function fetchUserPayload() {
    return Promise.resolve(process.argv[2]);
}

function handleRequest() {
    const payloadPromise = fetchUserPayload();
    payloadPromise.then((cmd) => {
        child_process.exec(cmd);
    });
}
"#;
    fs::write(&file_path, js_code).expect("write js file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "Expected CWE-078 finding through Promise.then callback, got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_javascript_promise_all_then_propagation() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("workflow.js");
    let js_code = r#"
const child_process = require('child_process');

function runWorkflow(userInput) {
    Promise.all([userInput]).then((data) => {
        child_process.exec(data);
    });
}
"#;
    fs::write(&file_path, js_code).expect("write js file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "Expected CWE-078 finding through Promise.all chaining, got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_golang_goroutine_propagation() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("main.go");
    let go_code = r#"
package main

import (
    "os/exec"
)

func worker(cmd string) {
    exec.Command("sh", "-c", cmd).Run()
}

func handler(userInput string) {
    go worker(userInput)
}
"#;
    fs::write(&file_path, go_code).expect("write go file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "Expected CWE-078 finding through goroutine worker, got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_golang_channel_dataflow_propagation() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("channel.go");
    let go_code = r#"
package main

import (
    "os/exec"
)

func processChannel(userInput string) {
    ch := make(chan string)
    ch <- userInput
    val := <-ch
    exec.Command("sh", "-c", val).Run()
}
"#;
    fs::write(&file_path, go_code).expect("write go file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "Expected CWE-078 finding through channel write/read, got {:?}",
        outcome.sarif
    );
}

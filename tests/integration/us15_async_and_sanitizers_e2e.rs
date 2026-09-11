//! Phase 15 E2E Verification: Asynchronous Event-Loop Dataflows & Advanced Sanitizer Resilience
//! Verifies end-to-end multi-language propagation across Python asyncio, JavaScript Promises,
//! Go goroutines/channels, allowlist & regex guards, and flawed filter retention.

#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;
use tempfile::tempdir;

#[test]
fn test_e2e_polyglot_async_and_sanitizer_suite() {
    let dir = tempdir().expect("create temp dir");

    // 1. Python asyncio task with vulnerability
    let py_vuln = dir.path().join("py_async_vuln.py");
    fs::write(
        &py_vuln,
        r#"
import asyncio
import os

async def run_cmd(c):
    os.system(c)

async def dispatch(req_data):
    task = asyncio.create_task(run_cmd(req_data))
    await task
"#,
    )
    .expect("write py");

    // 2. Python allowlist safe handler (no finding)
    let py_safe = dir.path().join("py_allowlist_safe.py");
    fs::write(
        &py_safe,
        r#"
import os

VALID = {"start", "stop", "restart"}

def safe_handler(req_data):
    if req_data in VALID:
        os.system(req_data)
"#,
    )
    .expect("write py safe");

    // 3. JS Promise with chained .then() vulnerability
    let js_vuln = dir.path().join("js_promise_vuln.js");
    fs::write(
        &js_vuln,
        r#"
const cp = require('child_process');

function handle(input) {
    Promise.resolve(input).then((cmd) => {
        cp.exec(cmd);
    });
}
"#,
    )
    .expect("write js");

    // 4. JS regex guard safe handler (no finding)
    let js_safe = dir.path().join("js_regex_safe.js");
    fs::write(
        &js_safe,
        r#"
const cp = require('child_process');

function handleSafe(input) {
    if (/^[a-zA-Z0-9_-]+$/.test(input)) {
        cp.exec(input);
    }
}
"#,
    )
    .expect("write js safe");

    // 5. Go channel write/read vulnerability
    let go_vuln = dir.path().join("go_chan_vuln.go");
    fs::write(
        &go_vuln,
        r#"
package main

import "os/exec"

func handleGo(raw string) {
    ch := make(chan string)
    ch <- raw
    cmd := <-ch
    exec.Command("sh", "-c", cmd).Run()
}
"#,
    )
    .expect("write go");

    // 6. Python flawed single-pass replace vulnerability (CWE-022)
    let py_flawed = dir.path().join("py_flawed_replace.py");
    fs::write(
        &py_flawed,
        r#"
def read_user_file(path_input):
    safe_path = path_input.replace("../", "")
    with open(safe_path, "r") as f:
        return f.read()
"#,
    )
    .expect("write py flawed");

    let outcome = run_scan(&[
        &py_vuln,
        &py_safe,
        &js_vuln,
        &js_safe,
        &go_vuln,
        &py_flawed,
    ]);

    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "Expected CWE-078 findings for async tasks and channels"
    );
    assert!(
        contains_rule(&outcome.sarif, "CWE-022"),
        "Expected CWE-022 finding for flawed replace filter"
    );

    // Verify exactly 4 findings: py_vuln, js_vuln, go_vuln, py_flawed (py_safe and js_safe have 0)
    let runs = outcome.sarif["runs"].as_array().expect("runs array");
    let results = runs[0]["results"].as_array().expect("results array");
    assert_eq!(
        results.len(),
        4,
        "Expected exactly 4 findings across the 6 test files, got: {results:?}"
    );
}

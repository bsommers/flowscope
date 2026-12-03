//! Phase 23, Task 1 (`.superpowers/sdd/2026-09-11-recall-expansion-and-continuous-benchmarking/
//! task-1-brief.md`): Language-Agnostic Collection & Comprehension Lowering.
//!
//! Taint previously dropped across list/dict comprehensions, `.map()`/`.filter()`/`.forEach()`
//! callbacks, and destructuring assignment, because the IR didn't model the implicit
//! element-binding loop these constructs represent (design spec 3.1). These tests cover the
//! brief's exact cases end-to-end (source parameter -> construct -> sink), plus a
//! "collection-unit safety" regression test per construct: a comprehension/`.map()`/
//! destructuring over a *fixed*, non-tainted literal must not be treated as implicitly tainted
//! just because it superficially resembles the tainted shape.

#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;
use tempfile::tempdir;

#[test]
fn test_python_list_comprehension_sink_dataflow() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os

def handler(payload):
    [os.system(x) for x in payload]
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "Expected CWE-078 finding through a list comprehension's element binding, got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_python_list_comprehension_over_fixed_collection_is_safe() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os

def handler():
    [os.system(x) for x in ["ping", "-c", "1"]]
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-078"),
        "A comprehension iterating a fixed literal list must not be treated as tainted, got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_python_dict_comprehension_dataflow() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os

def handler(req):
    data = {k: v for k, v in req.json()}
    os.system(data)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "Expected CWE-078 finding through a dict comprehension's element binding, got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_python_tuple_destructuring_dataflow() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os

def handler(tainted_tuple):
    a, b = tainted_tuple
    os.system(a)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "Expected CWE-078 finding through tuple-destructuring assignment, got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_python_tuple_destructuring_from_fixed_literal_is_safe() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os

def handler():
    a, b = ("safe", "literal")
    os.system(a)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-078"),
        "Destructuring a fixed literal tuple must not be treated as tainted, got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_javascript_map_callback_dataflow() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("server.js");
    let js_code = r#"
const child_process = require('child_process');

function handler(payload) {
    const results = payload.map(x => {
        child_process.exec(x);
        return x;
    });
}
"#;
    fs::write(&file_path, js_code).expect("write js file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "Expected CWE-078 finding through a .map() callback's element binding, got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_javascript_filter_callback_dataflow() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("server.js");
    let js_code = r#"
const child_process = require('child_process');

function handler(payload) {
    payload.filter(x => {
        child_process.exec(x);
        return true;
    });
}
"#;
    fs::write(&file_path, js_code).expect("write js file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "Expected CWE-078 finding through a .filter() callback's element binding, got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_javascript_foreach_callback_dataflow() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("server.js");
    let js_code = r#"
const child_process = require('child_process');

function handler(payload) {
    payload.forEach(x => child_process.exec(x));
}
"#;
    fs::write(&file_path, js_code).expect("write js file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "Expected CWE-078 finding through a .forEach() callback's element binding, got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_javascript_map_over_fixed_array_is_safe() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("server.js");
    let js_code = r#"
const child_process = require('child_process');

function handler() {
    ["safe1", "safe2"].forEach(x => child_process.exec(x));
}
"#;
    fs::write(&file_path, js_code).expect("write js file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-078"),
        ".forEach() over a fixed literal array must not be treated as tainted, got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_javascript_object_destructuring_dataflow() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("server.js");
    let js_code = r#"
const child_process = require('child_process');

function handler(req) {
    const { query } = req.body;
    child_process.exec(query);
}
"#;
    fs::write(&file_path, js_code).expect("write js file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "Expected CWE-078 finding through object-destructuring assignment, got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_golang_range_loop_dataflow() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("main.go");
    let go_code = r#"
package main

import "os/exec"

func Handler(payload []string) {
    for _, v := range payload {
        exec.Command("sh", "-c", v).Run()
    }
}
"#;
    fs::write(&file_path, go_code).expect("write go file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "Expected CWE-078 finding through a Go range loop's element binding, got {:?}",
        outcome.sarif
    );
}

#[test]
fn test_golang_range_over_fixed_slice_is_safe() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("main.go");
    let go_code = r#"
package main

import "os/exec"

func Handler() {
    for _, v := range []string{"safe", "literal"} {
        exec.Command("sh", "-c", v).Run()
    }
}
"#;
    fs::write(&file_path, go_code).expect("write go file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-078"),
        "Ranging over a fixed literal slice must not be treated as tainted, got {:?}",
        outcome.sarif
    );
}

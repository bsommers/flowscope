//! Phase 23, Task 2 (`.superpowers/sdd/2026-09-11-recall-expansion-and-continuous-benchmarking/
//! task-2-brief.md`): Field-Sensitive Class Instance Summaries (`self.*`, `this.*`).
//!
//! Recall bottleneck #3 (design spec section 3.2): taint set on `self.field = tainted_value` in
//! one method was invisible when a later, *separate* method call (`obj.execute()`) read
//! `self.field` — a `FunctionSummary` never tracked receiver (instance) state in/out, so the
//! chain broke at the class-instance boundary even though every other same-file call chain
//! already composed correctly (Phase 2).
//!
//! These tests cover the brief's exact two cases end-to-end (source parameter -> constructor or
//! setter -> receiver field -> a *different* method -> sink), plus a precision regression (the
//! same existing safe-pattern discipline that protects an ordinary parameter must still protect
//! a receiver field) and a same-file multi-hop chain to demonstrate the composition terminates
//! cleanly (no live re-walk, no unbounded recursion — design spec 3.2's "zero recursion
//! degradation").
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use serde_json::Value;
use std::fs;
use tempfile::tempdir;

/// Every `location.message.text` in the first `CWE-078` finding's first code flow, in order —
/// used to assert the flow shows the *real* intermediate steps (the setter/constructor call, the
/// field mutation, the consuming method call, the sink), not a flattened two-step approximation
/// (design spec 3.2: "exact SARIF flow fidelity").
fn cwe_078_code_flow_messages(sarif: &Value) -> Vec<String> {
    let finding = sarif["runs"][0]["results"]
        .as_array()
        .expect("results array")
        .iter()
        .find(|r| r["ruleId"] == "CWE-078")
        .unwrap_or_else(|| panic!("expected a CWE-078 finding, got {sarif:?}"));
    finding["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .expect("threadFlow locations array")
        .iter()
        .map(|loc| {
            loc["location"]["message"]["text"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        })
        .collect()
}

#[test]
fn constructor_assignment_reaches_a_sink_in_a_later_method_call() {
    // The brief's exact case 1: "Constructor assignment (self.raw_cmd = cmd) and later method
    // execution (self.run())."
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os

class Handler:
    def __init__(self, cmd):
        self.raw_cmd = cmd

    def run(self):
        os.system(self.raw_cmd)

def handler(user_input):
    obj = Handler(user_input)
    obj.run()
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected a CWE-078 finding through a constructor-assigned receiver field, got {:?}",
        outcome.sarif
    );

    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    let joined = messages.join(" | ");
    assert!(
        messages
            .iter()
            .any(|m| m.contains("call to 'Handler.__init__'")),
        "expected a real step for the constructor call itself, got: {joined}"
    );
    assert!(
        messages.iter().any(|m| m.contains("call to 'obj.run'")),
        "expected a real step for the crossing 'obj.run()' call, got: {joined}"
    );
}

#[test]
fn decoupled_setter_then_getter_method_calls_reach_a_sink() {
    // The brief's exact case 2 (and the task description's own worked example): a setter method
    // mutates `self.raw_cmd` from its argument; a *separate*, later method call reads it and
    // reaches a sink — no parameter of the second call itself carries the taint, only the
    // receiver's mutated field state does.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os

class Handler:
    def set_data(self, x):
        self.raw_cmd = x

    def run(self):
        os.system(self.raw_cmd)

def handler(user_input):
    obj = Handler()
    obj.set_data(user_input)
    obj.run()
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected a CWE-078 finding chained across a decoupled setter/getter call sequence, got {:?}",
        outcome.sarif
    );

    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    let joined = messages.join(" | ");
    assert!(
        messages
            .iter()
            .any(|m| m.contains("call to 'obj.set_data'")),
        "expected a real step for the crossing 'obj.set_data()' call, got: {joined}"
    );
    assert!(
        messages.iter().any(|m| m.contains("call to 'obj.run'")),
        "expected a real step for the crossing 'obj.run()' call, got: {joined}"
    );
}

#[test]
fn receiver_field_fed_into_a_safe_shell_false_call_is_not_flagged() {
    // Precision regression (design spec 3.2's binding constraint: overall precision must stay
    // >= 85%): a receiver field is seeded as a pseudo-source exactly like a parameter is
    // (`engine::propagate::analyze_for_cwe`), so it must be protected by the *same* existing
    // safe-pattern discipline a parameter already gets — here, `subprocess.run([...],
    // shell=False)` never treats a list argument as a shell-injection sink shape. This is
    // deliberately the same negative idiom `tests/integration/cwe_078.rs` already exercises for
    // an ordinary parameter, just routed through a receiver field instead.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import subprocess

class Runner:
    def set_target(self, host):
        self.host = host

    def run(self):
        subprocess.run(["ping", "-c", "1", self.host], shell=False)

def handler(user_input):
    r = Runner()
    r.set_target(user_input)
    r.run()
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-078"),
        "a receiver field passed as one element of a shell=False argument list must not be \
         flagged, got {:?}",
        outcome.sarif
    );
}

#[test]
fn three_hop_receiver_chain_terminates_and_finds_the_reachable_sink() {
    // "Zero recursion degradation" (brief): a same-file chain of three consecutive calls on the
    // same receiver — a constructor, an intermediate mutator that re-derives the field from
    // itself, then the sink-reaching method — must still terminate promptly (this composes via
    // the same bounded `engine::summary` fixed point every other same-file call chain already
    // uses, never a live re-walk) and still find the real, full-depth sink.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os

class Handler:
    def __init__(self, cmd):
        self.raw_cmd = cmd

    def touch(self):
        self.raw_cmd = self.raw_cmd

    def run(self):
        os.system(self.raw_cmd)

def handler(user_input):
    obj = Handler(user_input)
    obj.touch()
    obj.run()
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let start = std::time::Instant::now();
    let outcome = run_scan(&[&file_path]);
    let elapsed = start.elapsed();

    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected the three-hop receiver chain to still reach the sink, got {:?}",
        outcome.sarif
    );
    assert!(
        elapsed.as_millis() < 5000,
        "expected the three-hop receiver chain to terminate promptly, took {elapsed:?}"
    );
}

#[test]
fn captured_receiver_method_call_result_still_chains() {
    // Review finding #2: the original chaining hook only fired for a bare-statement dotted call
    // (`Stmt::ExprStmt`). `result = obj.run()` — the call's result *captured* into a variable via
    // `Stmt::Assign` — must chain identically; it previously didn't.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os

class Handler:
    def set_data(self, x):
        self.raw_cmd = x

    def run(self):
        os.system(self.raw_cmd)

def handler(user_input):
    obj = Handler()
    obj.set_data(user_input)
    result = obj.run()
    return result
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected chaining to fire even though 'obj.run()'s result is captured, got {:?}",
        outcome.sarif
    );
    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    let joined = messages.join(" | ");
    assert!(
        messages.iter().any(|m| m.contains("call to 'obj.run'")),
        "expected a real step for the crossing 'obj.run()' call, got: {joined}"
    );
}

#[test]
fn returned_receiver_method_call_result_still_chains() {
    // Review finding #2: `return obj.run()` — the `Stmt::Return` case — must also chain.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os

class Handler:
    def set_data(self, x):
        self.raw_cmd = x

    def run(self):
        os.system(self.raw_cmd)

def handler(user_input):
    obj = Handler()
    obj.set_data(user_input)
    return obj.run()
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected chaining to fire for a 'return obj.method()' statement, got {:?}",
        outcome.sarif
    );
    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    let joined = messages.join(" | ");
    assert!(
        messages.iter().any(|m| m.contains("call to 'obj.run'")),
        "expected a real step for the crossing 'obj.run()' call, got: {joined}"
    );
}

#[test]
fn ordinary_class_method_parameter_reaches_a_sink_without_receiver_chaining() {
    // Review finding #3: relaxing `is_relevant_class` (this task) means every plain class's
    // methods are now scanned as functions, not just gRPC servicer/Django-view ones. This
    // validates that relaxation is precision-safe for the case that never involves receiver
    // chaining at all: a method whose own *parameter* reaches a sink, with no `self.field`
    // read/write anywhere in the class (so `field_sink_paths`/`field_mutation_paths` are both
    // empty and the new receiver-chaining machinery never engages) — exactly one finding,
    // no spurious extras.
    //
    // This is a dedicated integration test rather than a `tests/fixtures/synth/corpus/python`
    // fixture: that corpus's gold-standard SARIF is generated by a separate, deterministic
    // Python tool (`tools/generate_gold.py`) with its own marker conventions and contract
    // suite (`tests/fixtures/synth/CLAUDE.md`) — adding a fixture there means regenerating and
    // re-validating the gold file through that tool, which is out of scope for this Rust-side
    // engine task to touch. The corpus also has zero Python classes today (confirmed via
    // review), so it structurally couldn't have caught this regression anyway.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os

class Executor:
    def run_command(self, cmd):
        os.system(cmd)

def handler(user_input):
    e = Executor()
    e.run_command(user_input)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    let cwe_078_findings: Vec<&Value> = outcome.sarif["runs"][0]["results"]
        .as_array()
        .expect("results array")
        .iter()
        .filter(|r| r["ruleId"] == "CWE-078")
        .collect();
    assert_eq!(
        cwe_078_findings.len(),
        1,
        "expected exactly one CWE-078 finding for an ordinary class method's own tainted \
         parameter (no spurious extras from scanning every plain class's methods, and no \
         receiver-chaining involvement since this class never touches self.*), got {:?}",
        outcome.sarif
    );
}

#[test]
fn javascript_constructor_assignment_reaches_a_sink_in_a_later_method_call() {
    // Review finding #1: the design spec's "generic across languages" requirement (`self.*` /
    // `this.*`) was previously exercised end-to-end only by Python tests — `resolve_class_method`'s
    // `"ClassName.method"` fallback (JS/TS's qualified-method-name convention) and
    // `flatten_js_member_expression`'s `this`-recognition fix were both unexercised. Mirrors
    // `constructor_assignment_reaches_a_sink_in_a_later_method_call` in JS/TS, including `new
    // Handler(...)` (JS's constructor-call syntax, distinct from Python's bare `Handler(...)`)
    // and JS's `constructor` method name (vs. Python's `__init__`).
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.js");
    let js_code = r#"
const { execSync } = require('child_process');

class Handler {
    constructor(cmd) {
        this.rawCmd = cmd;
    }

    run() {
        execSync(this.rawCmd);
    }
}

function handler(userInput) {
    const obj = new Handler(userInput);
    obj.run();
}
"#;
    fs::write(&file_path, js_code).expect("write javascript file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected a CWE-078 finding through a JS constructor-assigned receiver field, got {:?}",
        outcome.sarif
    );

    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    let joined = messages.join(" | ");
    assert!(
        messages
            .iter()
            .any(|m| m.contains("call to 'Handler.constructor'")),
        "expected a real step for the constructor call itself, got: {joined}"
    );
    assert!(
        messages.iter().any(|m| m.contains("call to 'obj.run'")),
        "expected a real step for the crossing 'obj.run()' call, got: {joined}"
    );
}

#[test]
fn javascript_decoupled_setter_then_getter_method_calls_reach_a_sink() {
    // Review finding #1: JS/TS analog of `decoupled_setter_then_getter_method_calls_reach_a_sink`.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.js");
    let js_code = r#"
const { execSync } = require('child_process');

class Handler {
    setData(x) {
        this.rawCmd = x;
    }

    run() {
        execSync(this.rawCmd);
    }
}

function handler(userInput) {
    const obj = new Handler();
    obj.setData(userInput);
    obj.run();
}
"#;
    fs::write(&file_path, js_code).expect("write javascript file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected a CWE-078 finding chained across a JS decoupled setter/getter sequence, got {:?}",
        outcome.sarif
    );

    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    let joined = messages.join(" | ");
    assert!(
        messages.iter().any(|m| m.contains("call to 'obj.setData'")),
        "expected a real step for the crossing 'obj.setData()' call, got: {joined}"
    );
    assert!(
        messages.iter().any(|m| m.contains("call to 'obj.run'")),
        "expected a real step for the crossing 'obj.run()' call, got: {joined}"
    );
}

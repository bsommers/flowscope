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

//! Phase 23, Task 4 (`.superpowers/sdd/2026-09-11-recall-expansion-and-continuous-benchmarking/
//! task-4-brief.md`): Class Hierarchy Analysis (CHA) & Interface Dispatch.
//!
//! Recall bottleneck #4 (design spec section 3.4): when code calls a method through an
//! interface/abstract-base-class-typed value rather than a concrete class, the engine couldn't
//! resolve which concrete implementation(s) the call might reach — so taint flowing through
//! polymorphic dispatch (a setter call on an interface-typed parameter, followed by a getter call
//! that reaches a sink, exactly Task 2's own field-mutation-chain shape but through a receiver
//! whose *declared* type is an interface/ABC, not a concrete class) was missed entirely: neither
//! call had anything to resolve `.method()` against, since Task 2's `chain_receiver_method_call`
//! only ever tracked a receiver seeded by a concrete `ClassName(...)` instantiation.
//!
//! These tests cover the brief's exact three language cases (Go interfaces, Python ABCs,
//! TypeScript interfaces) end-to-end, plus a multi-implementer fan-out case (CHA's own
//! over-approximation, deliberately: unioning facts across every candidate implementer), a
//! precision regression (an interface-typed receiver whose only known implementer is safe must
//! not be flagged), and a termination/perf case mirroring Task 2's own three-hop chain test.
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use serde_json::Value;
use std::fs;
use tempfile::tempdir;

/// Every `location.message.text` in the first `CWE-078` finding's first code flow, in order —
/// same helper shape as `tests/integration/test_instance_field_mutation_summaries.rs`, used to
/// assert the flow shows the real intermediate steps (both interface-dispatched calls), not a
/// flattened approximation.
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
fn python_abc_dispatch_chains_a_setter_and_getter_through_an_interface_typed_parameter() {
    // The brief's "Python abstract base classes and polymorphic method overrides" case: `shape`
    // is only ever known statically as `Shape` (an ABC) — never instantiated in this function at
    // all, so Task 2's constructor-triggered receiver tracking alone could never seed it. Only a
    // `ClassHierarchyIndex` lookup (`Shape` -> `{UnsafeShape}`) lets `shape.set_data(...)`/
    // `shape.render()` chain the way `obj.set_data(...)`/`obj.run()` already do for a concrete
    // `Handler` in Task 2's own test.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os
from abc import ABC, abstractmethod

class Shape(ABC):
    @abstractmethod
    def set_data(self, x): ...

    @abstractmethod
    def render(self): ...

class UnsafeShape(Shape):
    def set_data(self, x):
        self.raw = x

    def render(self):
        os.system(self.raw)

def handler(shape: Shape, user_input):
    shape.set_data(user_input)
    shape.render()
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected a CWE-078 finding through an ABC-typed receiver's setter/getter chain, got {:?}",
        outcome.sarif
    );

    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    let joined = messages.join(" | ");
    assert!(
        messages
            .iter()
            .any(|m| m.contains("call to 'shape.set_data'")),
        "expected a real step for the interface-dispatched 'shape.set_data()' call, got: {joined}"
    );
    assert!(
        messages.iter().any(|m| m.contains("call to 'shape.render'")),
        "expected a real step for the interface-dispatched 'shape.render()' call, got: {joined}"
    );
}

#[test]
fn typescript_interface_dispatch_chains_a_setter_and_getter_through_an_interface_typed_parameter() {
    // The brief's "TypeScript interface dispatch" case: `w`'s declared type is the `Writer`
    // interface (`implements Writer`, not a base class), never `new`-instantiated in this
    // function — the JS/TS analog of the Python ABC case above, exercising
    // `ir::javascript::extract_ts_class_bases`'s `implements_clause` parsing.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.ts");
    let ts_code = r#"
import { execSync } from 'child_process';

interface Writer {
    setData(x: string): void;
    write(): void;
}

class UnsafeWriter implements Writer {
    raw: string = "";

    setData(x: string) {
        this.raw = x;
    }

    write() {
        execSync(this.raw);
    }
}

function handler(w: Writer, userInput: string) {
    w.setData(userInput);
    w.write();
}
"#;
    fs::write(&file_path, ts_code).expect("write typescript file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected a CWE-078 finding through a TS interface-typed receiver's setter/getter chain, got {:?}",
        outcome.sarif
    );

    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    let joined = messages.join(" | ");
    assert!(
        messages.iter().any(|m| m.contains("call to 'w.setData'")),
        "expected a real step for the interface-dispatched 'w.setData()' call, got: {joined}"
    );
    assert!(
        messages.iter().any(|m| m.contains("call to 'w.write'")),
        "expected a real step for the interface-dispatched 'w.write()' call, got: {joined}"
    );
}

#[test]
fn go_interface_dispatch_chains_a_setter_and_getter_through_an_interface_typed_parameter() {
    // The brief's "Go interface method calls dispatched to concrete struct receivers" case — the
    // hardest of the three (design spec 3.4, dispatch note): Go has no `implements` keyword at
    // all, so `UnsafeWriter` satisfies `Writer` purely *structurally* (it defines every one of
    // `Writer`'s declared method names) — `engine::naming::build_class_hierarchy_index`'s
    // Go-specific branch, fed by `ir::golang`'s new `type X interface {...}` parsing
    // (`SourceFile::interfaces`). Also exercises `FunctionIr::receiver_var` (Go's receiver
    // identifier `w`, not a fixed `self`/`this` keyword) — without it, `w.raw = x` wouldn't be
    // recognized as a receiver-field mutation at all.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.go");
    let go_code = r#"
package main

import "os/exec"

type Writer interface {
    SetData(x string)
    Write()
}

type UnsafeWriter struct {
    raw string
}

func (w *UnsafeWriter) SetData(x string) {
    w.raw = x
}

func (w *UnsafeWriter) Write() {
    exec.Command("sh", "-c", w.raw)
}

func Handler(w Writer, userInput string) {
    w.SetData(userInput)
    w.Write()
}
"#;
    fs::write(&file_path, go_code).expect("write go file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected a CWE-078 finding through a Go structurally-typed interface receiver's \
         setter/getter chain, got {:?}",
        outcome.sarif
    );

    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    let joined = messages.join(" | ");
    assert!(
        messages.iter().any(|m| m.contains("call to 'w.SetData'")),
        "expected a real step for the interface-dispatched 'w.SetData()' call, got: {joined}"
    );
    assert!(
        messages.iter().any(|m| m.contains("call to 'w.Write'")),
        "expected a real step for the interface-dispatched 'w.Write()' call, got: {joined}"
    );
}

#[test]
fn multiple_implementers_fan_out_still_finds_the_vulnerable_one() {
    // CHA's defining trade-off (design spec 3.4 / module doc in `engine::propagate`): when an
    // interface has more than one registered implementer, every call through it fans out across
    // *all* of them and unions the resulting facts — a deliberate over-approximation (disclosed
    // in task-4-report.md), since the engine can't know statically which concrete type `shape`
    // holds at runtime. Here `SafeShape` never reaches a sink at all; only `UnsafeShape` does —
    // this asserts the union still surfaces the real, reachable vulnerability through the other
    // implementer, not just "whichever implementer happened to resolve first".
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.ts");
    let ts_code = r#"
import { execSync } from 'child_process';

interface Shape {
    setData(x: string): void;
    render(): void;
}

class SafeShape implements Shape {
    label: string = "";

    setData(x: string) {
        this.label = x;
    }

    render() {
        console.log("safe shape");
    }
}

class UnsafeShape implements Shape {
    raw: string = "";

    setData(x: string) {
        this.raw = x;
    }

    render() {
        execSync(this.raw);
    }
}

function handler(shape: Shape, userInput: string) {
    shape.setData(userInput);
    shape.render();
}
"#;
    fs::write(&file_path, ts_code).expect("write typescript file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected the CHA fan-out to still find the flow through the vulnerable implementer \
         (UnsafeShape) even though a safe implementer (SafeShape) also satisfies the same \
         interface, got {:?}",
        outcome.sarif
    );

    // Presence alone isn't enough proof this went through the fan-out composition:
    // `UnsafeShape.render()`'s own standalone per-function scan (every method is scanned as its
    // own entry point, `self.field`/`this.field` seeded as a pseudo-source there too) already
    // produces *a* CWE-078 finding regardless of any interface-dispatch composition at all. The
    // real, composition-specific evidence is the code flow's real "call to 'shape.setData'"/
    // "call to 'shape.render'" steps — only present when `handler`'s own two dotted calls
    // actually resolved through `ClassHierarchyIndex` fan-out.
    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    let joined = messages.join(" | ");
    assert!(
        messages.iter().any(|m| m.contains("call to 'shape.setData'")),
        "expected a real step for the interface-dispatched 'shape.setData()' call (not just \
         UnsafeShape.render()'s own standalone finding), got: {joined}"
    );
    assert!(
        messages.iter().any(|m| m.contains("call to 'shape.render'")),
        "expected a real step for the interface-dispatched 'shape.render()' call (not just \
         UnsafeShape.render()'s own standalone finding), got: {joined}"
    );
}

#[test]
fn interface_typed_receiver_with_only_a_safe_implementer_is_not_flagged() {
    // Precision regression (global constraint: overall benchmark precision must stay >= 85%,
    // this task's own binding constraint): the exact same safe-pattern discipline Task 2's own
    // `receiver_field_fed_into_a_safe_shell_false_call_is_not_flagged` test protects for a
    // concrete class must still hold when the receiver is interface-typed and its only known
    // implementer is safe — CHA fan-out must never manufacture a finding a real implementer
    // couldn't actually produce.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import subprocess
from abc import ABC, abstractmethod

class Runner(ABC):
    @abstractmethod
    def set_target(self, host): ...

    @abstractmethod
    def run(self): ...

class SafeRunner(Runner):
    def set_target(self, host):
        self.host = host

    def run(self):
        subprocess.run(["ping", "-c", "1", self.host], shell=False)

def handler(runner: Runner, user_input):
    runner.set_target(user_input)
    runner.run()
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-078"),
        "an interface-typed receiver whose only known implementer safely passes the field as one \
         element of a shell=False argument list must not be flagged, got {:?}",
        outcome.sarif
    );
}

#[test]
fn three_hop_interface_dispatch_chain_terminates_promptly() {
    // "Termination and cycle safety" (brief step 4) / "zero recursion degradation" (design spec
    // 3.2, extended here to interface dispatch): a same-file chain of three consecutive calls on
    // an interface-typed receiver must still terminate promptly — CHA fan-out only ever splices
    // against already-computed `FunctionSummary`s from `engine::summary`'s existing bounded
    // fixed point (never a live re-walk), so this composes the same way Task 2's own
    // `three_hop_receiver_chain_terminates_and_finds_the_reachable_sink` test already verifies
    // for a concrete class.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os
from abc import ABC, abstractmethod

class Handler(ABC):
    @abstractmethod
    def set_cmd(self, cmd): ...

    @abstractmethod
    def touch(self): ...

    @abstractmethod
    def run(self): ...

class ShellHandler(Handler):
    def set_cmd(self, cmd):
        self.raw_cmd = cmd

    def touch(self):
        self.raw_cmd = self.raw_cmd

    def run(self):
        os.system(self.raw_cmd)

def dispatch(handler: Handler, user_input):
    handler.set_cmd(user_input)
    handler.touch()
    handler.run()
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let start = std::time::Instant::now();
    let outcome = run_scan(&[&file_path]);
    let elapsed = start.elapsed();

    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected the three-hop interface-dispatch chain to still reach the sink, got {:?}",
        outcome.sarif
    );
    assert!(
        elapsed.as_millis() < 5000,
        "expected the three-hop interface-dispatch chain to terminate promptly, took {elapsed:?}"
    );

    // Presence alone isn't enough proof this went through the chain: `ShellHandler.run()`'s own
    // standalone per-function scan already seeds `self.raw_cmd` as a pseudo-source and finds
    // `os.system(self.raw_cmd)` regardless of any caller-side composition. The real,
    // composition-specific evidence is a real "call to 'handler.set_cmd'" step in the flow —
    // only present when `dispatch`'s interface-typed `handler` parameter was actually resolved
    // through `ClassHierarchyIndex` fan-out to `ShellHandler`.
    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    let joined = messages.join(" | ");
    assert!(
        messages
            .iter()
            .any(|m| m.contains("call to 'handler.set_cmd'")),
        "expected a real step for the interface-dispatched 'handler.set_cmd()' call (not just \
         ShellHandler.run()'s own standalone finding), got: {joined}"
    );
}

#[test]
fn base_class_typed_parameter_with_no_polymorphism_resolves_the_base_class_own_chain() {
    // Review finding #2 (`naming::build_class_hierarchy_index`'s nominal branch previously only
    // registered `base -> {subclass}`, never `base -> {base}` itself): a parameter typed as a
    // plain, never-subclassed, non-abstract class — no interface, no ABC, no polymorphism
    // involved at all — must still resolve that class's own setter/getter chain. Before the fix,
    // `Handler` never self-registered in the `ClassHierarchyIndex` at all (it's nobody's *base*
    // here), so `handler: Handler` was never seeded as a tracked receiver, and this exact chain
    // (a receiver referenced only by its declared type, never instantiated in this function) was
    // an unrecognized recall gap even for the plainest possible case.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os

class Handler:
    def set_cmd(self, cmd):
        self.raw_cmd = cmd

    def run(self):
        os.system(self.raw_cmd)

def dispatch(handler: Handler, user_input):
    handler.set_cmd(user_input)
    handler.run()
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected a CWE-078 finding through a plain base-class-typed receiver's setter/getter \
         chain (no ABC/interface involved), got {:?}",
        outcome.sarif
    );

    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    let joined = messages.join(" | ");
    assert!(
        messages
            .iter()
            .any(|m| m.contains("call to 'handler.set_cmd'")),
        "expected a real step for the 'handler.set_cmd()' call (not just Handler.run()'s own \
         standalone finding), got: {joined}"
    );
    assert!(
        messages.iter().any(|m| m.contains("call to 'handler.run'")),
        "expected a real step for the 'handler.run()' call, got: {joined}"
    );
}

#[test]
fn two_implementers_calling_each_other_through_the_interface_terminates_promptly() {
    // Coverage nice-to-have (reviewer-suggested, not required — the termination argument is
    // structurally sound regardless: CHA fan-out only ever splices against already-computed
    // `FunctionSummary`s from `engine::summary`'s own bounded fixed point, never a live re-walk
    // into the callee, so a cycle in the *interface dispatch graph* can't become a cycle in the
    // *analysis* itself). Still worth a direct smoke test: two implementers of the same interface
    // whose own methods call back into another interface-typed parameter of that same interface
    // — the interface-dispatch analog of Task 2's `mutual_recursion_terminates_and_produces_no_
    // coverage_gap` — must still terminate promptly rather than hang or blow the stack.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
from abc import ABC, abstractmethod

class Node(ABC):
    @abstractmethod
    def ping(self, other): ...

class NodeA(Node):
    def ping(self, other):
        other.ping(self)

class NodeB(Node):
    def ping(self, other):
        other.ping(self)

def handler(node: Node):
    node.ping(node)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let start = std::time::Instant::now();
    let outcome = run_scan(&[&file_path]);
    let elapsed = start.elapsed();

    assert_eq!(
        outcome.exit_code, 0,
        "expected a clean scan of a mutually-recursive interface-dispatch cycle, got {:?}",
        outcome.sarif
    );
    assert!(
        elapsed.as_millis() < 5000,
        "expected a mutually-recursive interface-dispatch cycle to terminate promptly, took {elapsed:?}"
    );
}

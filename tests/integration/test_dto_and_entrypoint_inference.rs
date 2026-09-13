//! Phase 23, Task 5 (`.superpowers/sdd/2026-09-11-recall-expansion-and-continuous-benchmarking/
//! task-5-brief.md`): Automated Entrypoint & DTO Schema Inference.
//!
//! Recall bottleneck #5 (design spec section 3.5, "Non-Standard Entrypoint Sourcing, ~8% of
//! FNs"): two concrete gaps —
//! 1. A typed DTO/dataclass/struct parameter (`def handler(payload: UserInputDTO)`) needs its
//!    own scalar fields recognized as untrusted, not just the bare parameter name.
//! 2. CLI argument-parser call results (`argparse.parse_args()`, Go `cobra` flag bindings)
//!    aren't recognized as taint sources at all.
//!
//! **A note on what these tests actually demonstrate for DTO fields**: this engine's pre-
//! existing design (module doc: "Sources are function parameters") already makes *any* dotted
//! attribute/subscript chain rooted at a tainted parameter inherit its taint, via a generic
//! base-name fallback in `eval_taint`'s `Expr::Name` handling — confirmed empirically: even
//! `def handler(payload): os.system(payload.address.street)`, with `payload` completely
//! untyped, was already flagged as CWE-078 *before* this task's implementation. So a bare
//! "does a finding exist" assertion for a parameter-typed DTO would pass trivially either way
//! and wouldn't prove the new DTO-schema-aware seeding actually fired. Every positive DTO test
//! below instead asserts the specific `codeFlow` source message this task's new seeding
//! produces (`"source: DTO field '<param>.<field>'"`, vs. the pre-existing generic
//! `"source: parameter '<param>'"`) — a genuine, implementation-dependent signal, the same
//! rigor Task 2/4's tests already applied to their own composed-call-step messages. The CLI
//! argument-parser and Go cobra cases, by contrast, are genuinely new sources with no pre-
//! existing coverage at all (verified: pre-implementation, neither produced any finding), so a
//! plain "finding exists" assertion is already load-bearing there.
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use serde_json::Value;
use std::fs;
use std::time::Instant;
use tempfile::tempdir;

/// Every `location.message.text` in the first `CWE-078` finding's first code flow, in order.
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

/// Every top-level `result.message.text` for `CWE-078` findings (one string per finding, not
/// per code-flow step) — used by the private-helper-pruning tests to check *which function*
/// each finding is attributed to (`sarif::serialize` renders `"{message} (in function
/// '{function}')"` for every result).
fn cwe_078_result_messages(sarif: &Value) -> Vec<String> {
    sarif["runs"][0]["results"]
        .as_array()
        .expect("results array")
        .iter()
        .filter(|r| r["ruleId"] == "CWE-078")
        .map(|r| r["message"]["text"].as_str().unwrap_or_default().to_string())
        .collect()
}

// ---------------------------------------------------------------------------------------------
// 1. Typed DTO / Pydantic / Dataclass / Go struct parameters (brief's TDD step 1, first bullet)
// ---------------------------------------------------------------------------------------------

#[test]
fn python_plain_typed_class_dto_parameter_field_seeded_as_taint_source() {
    // A plain, non-decorated, type-annotated class used purely as a typed DTO — the brief's own
    // worked example shape (`def handler(payload: UserInputDTO)`), no dataclass/Pydantic
    // decorator at all.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os

class UserInputDTO:
    username: str
    email: str

def handler(payload: UserInputDTO):
    os.system(payload.username)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected a CWE-078 finding through a typed DTO parameter's own field, got {:?}",
        outcome.sarif
    );
    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    assert!(
        messages
            .iter()
            .any(|m| m.contains("source: DTO field 'payload.username'")),
        "expected the DTO-schema-aware seeding to fire (not just the pre-existing generic \
         parameter fallback), got: {}",
        messages.join(" | ")
    );
}

#[test]
fn python_pydantic_model_dto_parameter_field_seeded_as_taint_source() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os
from pydantic import BaseModel

class UserInputDTO(BaseModel):
    username: str
    email: str

def handler(payload: UserInputDTO):
    os.system(payload.username)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected a CWE-078 finding through a Pydantic model DTO parameter's own field, got {:?}",
        outcome.sarif
    );
    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    assert!(
        messages
            .iter()
            .any(|m| m.contains("source: DTO field 'payload.username'")),
        "expected the DTO-schema-aware seeding to fire for a Pydantic model, got: {}",
        messages.join(" | ")
    );
}

#[test]
fn python_dataclass_dto_parameter_field_seeded_as_taint_source() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os
from dataclasses import dataclass

@dataclass
class UserInputDTO:
    username: str
    email: str

def handler(payload: UserInputDTO):
    os.system(payload.username)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected a CWE-078 finding through a @dataclass DTO parameter's own field, got {:?}",
        outcome.sarif
    );
    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    assert!(
        messages
            .iter()
            .any(|m| m.contains("source: DTO field 'payload.username'")),
        "expected the DTO-schema-aware seeding to fire for a @dataclass, got: {}",
        messages.join(" | ")
    );
}

#[test]
fn go_struct_dto_parameter_field_seeded_as_taint_source() {
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.go");
    let go_code = r#"
package main

import "os/exec"

type UserInputDTO struct {
    Username string
    Email    string
}

func Handler(payload UserInputDTO) {
    exec.Command("sh", "-c", payload.Username).Run()
}
"#;
    fs::write(&file_path, go_code).expect("write go file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected a CWE-078 finding through a Go struct DTO parameter's own field, got {:?}",
        outcome.sarif
    );
    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    assert!(
        messages
            .iter()
            .any(|m| m.contains("source: DTO field 'payload.Username'")),
        "expected the DTO-schema-aware seeding to fire for a Go struct, got: {}",
        messages.join(" | ")
    );
}

// ---------------------------------------------------------------------------------------------
// 2. Recursive unpacking + precision boundary + cycle/perf safety
// ---------------------------------------------------------------------------------------------

#[test]
fn nested_dto_typed_field_is_recursively_unpacked() {
    // `UserInputDTO.address`'s own declared type (`AddressDTO`) is itself a known local
    // dataclass — the brief/design-spec's "recursive type annotation inspection" requirement.
    // `payload.address.street` should be seeded directly (a two-level nested field), not just
    // `payload.address` as an opaque whole.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os
from dataclasses import dataclass

@dataclass
class AddressDTO:
    street: str

@dataclass
class UserInputDTO:
    username: str
    address: AddressDTO

def handler(payload: UserInputDTO):
    os.system(payload.address.street)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected a CWE-078 finding through a recursively-unpacked nested DTO field, got {:?}",
        outcome.sarif
    );
    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    assert!(
        messages
            .iter()
            .any(|m| m.contains("source: DTO field 'payload.address.street'")),
        "expected the nested field 'payload.address.street' to be seeded by recursive DTO \
         unpacking (not just the one-hop 'payload.address'), got: {}",
        messages.join(" | ")
    );
}

#[test]
fn dto_field_seeding_does_not_apply_when_parameter_type_is_not_a_known_local_class() {
    // Precision floor: only a parameter whose *type* actually names a known local DTO/dataclass
    // gets its fields seeded — an unrelated/unresolved type name must not trigger it. A finding
    // still exists (the pre-existing generic "every parameter is a source" behavior, unrelated
    // to this task), but its source message must be the generic parameter one, not the
    // DTO-specific one — proving the type-gate actually gates, not just that some finding fired.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os

class Foo:
    secret: str

def handler(payload: NotAKnownType):
    os.system(payload.username)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    assert!(
        messages.iter().any(|m| m.contains("source: parameter 'payload'")),
        "expected the pre-existing generic parameter source message (unrelated to DTO \
         seeding), got: {}",
        messages.join(" | ")
    );
    assert!(
        !messages.iter().any(|m| m.contains("source: DTO field")),
        "DTO-field seeding must not fire for a parameter typed with an unknown/unrelated type \
         name (precision floor), got: {}",
        messages.join(" | ")
    );
}

#[test]
fn self_referential_dto_type_terminates_promptly_and_still_seeds_its_own_direct_field() {
    // A self-referential DTO type (`NodeDTO.next: NodeDTO`) must not cause unbounded recursion
    // while unpacking its own schema — bounded via `collect_dto_field_names`'s `visited` guard
    // (and `MAX_DTO_UNPACK_DEPTH` as a second, independent bound). The DTO's own *direct* field
    // (`value`, not part of the cycle) must still be correctly seeded and reachable.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os
from dataclasses import dataclass

@dataclass
class NodeDTO:
    value: str
    next: NodeDTO

def handler(payload: NodeDTO):
    os.system(payload.value)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let start = Instant::now();
    let outcome = run_scan(&[&file_path]);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs() < 5,
        "expected a self-referential DTO type to terminate promptly (bounded recursion), took \
         {elapsed:?}"
    );
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected the self-referential DTO's own direct field to still be seeded, got {:?}",
        outcome.sarif
    );
    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    assert!(
        messages
            .iter()
            .any(|m| m.contains("source: DTO field 'payload.value'")),
        "expected 'payload.value' to be seeded despite the cyclic 'next: NodeDTO' field, got: {}",
        messages.join(" | ")
    );
}

// ---------------------------------------------------------------------------------------------
// 3. CLI argument parsers (brief's TDD step 1, second bullet): argparse, click, cobra
// ---------------------------------------------------------------------------------------------

#[test]
fn argparse_parse_args_result_is_seeded_as_a_taint_source() {
    // Verified empirically before implementing: `args = parser.parse_args()` produced *no*
    // taint at all pre-implementation (the call has zero arguments, so the pre-existing
    // conservative "unmatched call preserves taint from its arguments" default has nothing to
    // preserve) — a genuinely new source, not a message-text refinement of an existing finding.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import argparse
import os

def handler():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cmd")
    args = parser.parse_args()
    os.system(args.cmd)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected a CWE-078 finding through argparse's parse_args() result, got {:?}",
        outcome.sarif
    );
    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    assert!(
        messages
            .iter()
            .any(|m| m.contains("source: CLI argument parser 'parser.parse_args'")),
        "expected a real CLI-argument-parser source step, got: {}",
        messages.join(" | ")
    );
}

#[test]
fn click_command_option_parameter_reaches_a_sink() {
    // Unlike argparse/cobra, a click command's option/argument values arrive as ordinary
    // function *parameters* — already covered by this engine's pre-existing "every parameter is
    // a source" design (module doc), confirmed empirically to already hold pre-implementation.
    // Kept as an explicit regression-locking test (the brief names click as one of the three CLI
    // parser shapes to cover) rather than a claim of new engine behavior.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os
import click

@click.command()
@click.option("--cmd")
def handler(cmd):
    os.system(cmd)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected a CWE-078 finding through a click command's own option parameter, got {:?}",
        outcome.sarif
    );
}

#[test]
fn go_cobra_flag_binding_seeds_the_bound_variable_as_a_taint_source() {
    // Verified empirically before implementing: `cmd.Flags().StringVar(&name, ...)` left `name`
    // completely untainted pre-implementation (a bare void-call statement with no recognized
    // effect at all) — a genuinely new source.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.go");
    let go_code = r#"
package main

import "os/exec"

func runCmd(cmd *Command, args []string) {
    var name string
    cmd.Flags().StringVar(&name, "name", "", "the name")
    exec.Command("sh", "-c", name).Run()
}
"#;
    fs::write(&file_path, go_code).expect("write go file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected a CWE-078 finding through a cobra flag-bound variable, got {:?}",
        outcome.sarif
    );
    let messages = cwe_078_code_flow_messages(&outcome.sarif);
    assert!(
        messages
            .iter()
            .any(|m| m.contains("source: CLI flag binding 'name'")),
        "expected a real cobra flag-binding source step, got: {}",
        messages.join(" | ")
    );
}

// ---------------------------------------------------------------------------------------------
// 4. Private helper pruning preserved (brief's TDD step 3 / dispatch's explicit requirement)
// ---------------------------------------------------------------------------------------------

#[test]
fn private_helper_with_dto_typed_parameter_direct_finding_still_suppressed_but_composes() {
    // Mirrors the pre-existing private-helper-pruning mechanism
    // (`engine::propagate::record_hit_and_finding`, `ctx.func_name.starts_with('_')`) for a
    // plain tainted parameter — a `_`-prefixed function whose own DTO-typed parameter reaches a
    // sink directly must NOT get its own standalone finding, but a public caller composing
    // through it must still see the real, composed finding. Proves the new DTO-field pseudo-
    // source's contributing identity is the real parameter name (`payload`), not the dotted
    // field name, so it flows through the *existing* `param_sink_paths` composition mechanism
    // unmodified.
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import os

class UserInputDTO:
    username: str

def _handle_payload(payload: UserInputDTO):
    os.system(payload.username)

def main(payload: UserInputDTO):
    _handle_payload(payload)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    let messages = cwe_078_result_messages(&outcome.sarif);
    assert_eq!(
        messages.len(),
        1,
        "expected exactly one CWE-078 finding (the composed one on the public caller), got: {:?}",
        messages
    );
    assert!(
        !messages.iter().any(|m| m.contains("in function '_handle_payload'")),
        "the private helper's own direct finding must be suppressed, got: {:?}",
        messages
    );
    assert!(
        messages.iter().any(|m| m.contains("in function 'main'")),
        "expected the composed finding attributed to the public caller, got: {:?}",
        messages
    );
}

#[test]
fn private_helper_with_cli_parser_call_direct_finding_still_suppressed_but_composes() {
    // Same mechanism as above, for a CLI-argument-parser-sourced taint instead of a DTO field:
    // a `_`-prefixed, zero-parameter helper's own `parse_args()`-derived finding is suppressed
    // directly, but a public caller that receives the parsed result still gets a real, composed
    // finding (composing via the pre-existing "callee has no parameters, but its return is
    // unconditionally tainted" fallback in `eval_taint`'s call-composition path).
    let dir = tempdir().expect("create temp dir");
    let file_path = dir.path().join("app.py");
    let py_code = r#"
import argparse
import os

def _parse_cli_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cmd")
    return parser.parse_args()

def main():
    args = _parse_cli_args()
    os.system(args.cmd)
"#;
    fs::write(&file_path, py_code).expect("write python file");

    let outcome = run_scan(&[&file_path]);
    let messages = cwe_078_result_messages(&outcome.sarif);
    assert_eq!(
        messages.len(),
        1,
        "expected exactly one CWE-078 finding (the composed one on the public caller), got: {:?}",
        messages
    );
    assert!(
        !messages.iter().any(|m| m.contains("in function '_parse_cli_args'")),
        "the private helper's own direct finding must be suppressed, got: {:?}",
        messages
    );
    assert!(
        messages.iter().any(|m| m.contains("in function 'main'")),
        "expected the composed finding attributed to the public caller, got: {:?}",
        messages
    );
}

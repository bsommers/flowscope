//! Phase 5 (specs/008-cross-service-http-taint), FR-003: when two scanned services both have a
//! handler decorated with the same contract-declared path, the call resolves `Unresolved` rather
//! than guessed.
#[path = "../common/mod.rs"]
mod common;

use std::path::Path;
use std::process::Command;

use serde_json::Value;

use common::repo_root;

fn run_scan_with_contract(paths: &[&Path], contract: &Path) -> Value {
    let exe = env!("CARGO_BIN_EXE_flowscope");
    let output = Command::new(exe)
        .current_dir(repo_root())
        .arg("scan")
        .arg("--source-mode")
        .arg("all-params")
        .args(paths)
        .arg("--contract")
        .arg(contract)
        .output()
        .expect("failed to execute flowscope binary");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("stdout was not valid JSON: {e}\nstdout: {stdout}\nstderr: {stderr}")
    })
}

#[test]
fn ambiguous_handler_across_two_services_is_not_guessed() {
    let base = repo_root().join("tests/fixtures/crossservice/ambiguous_handler");
    let app_root = base.join("app/src");
    let service_a = base.join("service_a/src");
    let service_b = base.join("service_b/src");
    let contract = base.join("shared.openapi.yaml");

    let sarif = run_scan_with_contract(&[&app_root, &service_a, &service_b], &contract);

    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let entry_finding = results.iter().find(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'entry'"))
    });
    assert!(
        entry_finding.is_none(),
        "an outbound call matching two handlers across two services must resolve unresolved, \
         never guessed, got: {results:?}"
    );

    // Each service's own handler is still independently analyzed and correctly flags on its own.
    let handler_findings = results
        .iter()
        .filter(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'handler'"))
        })
        .count();
    assert_eq!(
        handler_findings, 2,
        "expected both service_a's and service_b's own handler() to independently flag, \
         got: {results:?}"
    );
}

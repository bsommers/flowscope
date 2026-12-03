//! Phase 5 (specs/008-cross-service-http-taint), User Story 3, Acceptance Scenario 1: every step
//! of a cross-service finding's path identifies its service, in addition to Phase 4's existing
//! package/file/function identification. No new code — reuses Phase 4's `CodeFlowStep.package`
//! mechanism outright (research.md #6), since Service == Package Root for this increment.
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
fn every_step_of_a_cross_service_finding_names_its_service() {
    let base = repo_root().join("tests/fixtures/crossservice/http_basic");
    let order_root = base.join("order_service/src");
    let shipping_root = base.join("shipping_service/src");
    let contract = base.join("shipping.openapi.yaml");

    let sarif = run_scan_with_contract(&[&order_root, &shipping_root], &contract);

    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let finding = results
        .iter()
        .find(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'entry'"))
        })
        .unwrap_or_else(|| {
            panic!("expected a CWE-078 finding attributed to 'entry', got: {results:?}")
        });

    let locations = finding["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();
    let messages: Vec<&str> = locations
        .iter()
        .map(|l| l["location"]["message"]["text"].as_str().unwrap())
        .collect();

    assert!(
        messages.iter().any(|m| m.contains("package")
            && m.contains("order_service")
            && m.contains("entry.py")),
        "expected a step naming the order_service and entry.py, got: {messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("package")
            && m.contains("shipping_service")
            && m.contains("handler.py")),
        "expected a step naming the shipping_service and handler.py, got: {messages:?}"
    );
}

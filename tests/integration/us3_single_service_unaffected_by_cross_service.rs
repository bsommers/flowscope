//! Phase 5 (specs/008-cross-service-http-taint), User Story 3, Acceptance Scenario 2: a finding
//! entirely within one service, even within a multi-service scan, is unaffected by this feature —
//! its own steps all report one consistent service value, mirroring Phase 4's own equivalent
//! check.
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
fn a_same_service_finding_within_a_multi_service_scan_reports_one_consistent_service() {
    let base = repo_root().join("tests/fixtures/crossservice/http_basic");
    let order_root = base.join("order_service/src");
    let shipping_root = base.join("shipping_service/src");
    let contract = base.join("shipping.openapi.yaml");

    let sarif = run_scan_with_contract(&[&order_root, &shipping_root], &contract);

    let results = sarif["runs"][0]["results"].as_array().unwrap();
    // `handler` in shipping_service is also analyzed as its own standalone entry point (Phase
    // 1's conservative "any parameter is untrusted" model) - a single-function finding entirely
    // within the shipping_service, even though this scan spans two services.
    let finding = results
        .iter()
        .find(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'handler'"))
        })
        .unwrap_or_else(|| {
            panic!("expected handler's own standalone finding to exist, got: {results:?}")
        });

    let locations = finding["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();
    let messages: Vec<&str> = locations
        .iter()
        .map(|l| l["location"]["message"]["text"].as_str().unwrap())
        .collect();
    assert!(
        messages.iter().all(|m| m.contains("shipping_service")),
        "expected every step of this same-service finding to report the same 'shipping_service', \
         got: {messages:?}"
    );
}

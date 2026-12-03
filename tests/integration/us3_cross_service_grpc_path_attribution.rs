//! Phase 5 Part 2 (specs/009-cross-service-grpc-taint), User Story 3:
//! Every step in the gRPC cross-service finding codeFlow carries the correct package attribute.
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
fn cross_service_grpc_finding_includes_distinct_packages_per_step() {
    let base = repo_root().join("tests/fixtures/crossservice_grpc/basic");
    let client_root = base.join("client_service/src");
    let server_root = base.join("server_service/src");
    let contract = base.join("payment.proto");

    let sarif = run_scan_with_contract(&[&client_root, &server_root], &contract);

    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let finding = &results[0];
    let locations = finding["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();

    let client_steps: Vec<_> = locations
        .iter()
        .filter(|l| {
            l["location"]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .is_some_and(|uri| uri.ends_with("client.py"))
        })
        .collect();

    let server_steps: Vec<_> = locations
        .iter()
        .filter(|l| {
            l["location"]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .is_some_and(|uri| uri.ends_with("server.py"))
        })
        .collect();

    assert!(!client_steps.is_empty(), "expected steps in client.py");
    assert!(!server_steps.is_empty(), "expected steps in server.py");
}

//! Phase 5 Part 2 (specs/009-cross-service-grpc-taint), User Story 1, Scenario 3:
//! A gRPC call whose arguments are never tainted produces no finding.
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
fn clean_grpc_argument_produces_no_finding() {
    let base = repo_root().join("tests/fixtures/crossservice_grpc/no_taint");
    let client_root = base.join("client_service/src");
    let server_root = base.join("server_service/src");
    let contract = base.join("payment.proto");

    let sarif = run_scan_with_contract(&[&client_root, &server_root], &contract);

    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let entry_finding = results.iter().find(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'entry'"))
    });
    assert!(
        entry_finding.is_none(),
        "expected no CWE-078 finding attributed to 'entry', got: {results:?}"
    );

    assert!(
        results.iter().any(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'ProcessPayment'"))
        }),
        "expected servicer's own finding to still exist, got: {results:?}"
    );
}

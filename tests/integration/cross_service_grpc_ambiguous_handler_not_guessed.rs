//! Phase 5 Part 2 (specs/009-cross-service-grpc-taint), Rule 3 & SC-002:
//! When two scanned roots provide matching servicer handlers for a contract RPC,
//! resolution is ambiguous and returns zero findings (never guessed).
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
fn ambiguous_servicer_handler_produces_zero_findings_not_guessed() {
    let base = repo_root().join("tests/fixtures/crossservice_grpc/ambiguous");
    let client_root = base.join("client/src");
    let server1_root = base.join("server1/src");
    let server2_root = base.join("server2/src");
    let contract = base.join("payment.proto");

    let sarif = run_scan_with_contract(&[&client_root, &server1_root, &server2_root], &contract);

    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let entry_finding = results.iter().find(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'entry'"))
    });
    assert!(
        entry_finding.is_none(),
        "an outbound gRPC call matching two handlers across two services must resolve unresolved, \
         never guessed, got: {results:?}"
    );

    let handler_findings = results
        .iter()
        .filter(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'ProcessPayment'"))
        })
        .count();
    assert_eq!(
        handler_findings, 2,
        "expected both server1 and server2 ProcessPayment handlers to independently flag, \
         got: {results:?}"
    );
}

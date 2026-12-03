//! Phase 5 Part 2 (specs/009-cross-service-grpc-taint), User Story 1, Scenario 4:
//! A gRPC call scanned without a contract is treated as unresolved (never guessed, never a coverage gap).
#[path = "../common/mod.rs"]
mod common;

use std::path::Path;
use std::process::Command;

use serde_json::Value;

use common::repo_root;

fn run_scan(paths: &[&Path]) -> Value {
    let exe = env!("CARGO_BIN_EXE_flowscope");
    let output = Command::new(exe)
        .current_dir(repo_root())
        .arg("scan")
        .arg("--source-mode")
        .arg("all-params")
        .args(paths)
        .output()
        .expect("failed to execute flowscope binary");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("stdout was not valid JSON: {e}\nstdout: {stdout}\nstderr: {stderr}")
    })
}

#[test]
fn grpc_call_without_contract_is_unresolved_with_zero_findings() {
    let base = repo_root().join("tests/fixtures/crossservice_grpc/basic");
    let client_root = base.join("client_service/src");
    let server_root = base.join("server_service/src");

    let sarif = run_scan(&[&client_root, &server_root]);

    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let entry_finding = results.iter().find(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'entry'"))
    });
    assert!(
        entry_finding.is_none(),
        "expected no cross-service finding without a contract to link the call, got: {results:?}"
    );

    assert!(
        results.iter().any(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'ProcessPayment'"))
        }),
        "expected servicer's own standalone finding to still exist, got: {results:?}"
    );

    let notifications = &sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"];
    let has_coverage_gap = notifications
        .as_array()
        .map(|arr| {
            arr.iter()
                .any(|n| n["descriptor"]["id"] == "flowscope/coverage-gap")
        })
        .unwrap_or(false);
    assert!(
        !has_coverage_gap,
        "an unlinked cross-service call must never become a coverage gap, got: {notifications:?}"
    );
}

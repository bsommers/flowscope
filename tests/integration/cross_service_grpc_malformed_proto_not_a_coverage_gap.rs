//! Phase 5 Part 2 (specs/009-cross-service-grpc-taint), FR-007:
//! A malformed .proto file is skipped without crashing and produces zero coverage gaps.
#[path = "../common/mod.rs"]
mod common;

use std::process::Command;

use serde_json::Value;

use common::repo_root;

#[test]
fn malformed_proto_file_is_skipped_cleanly_with_zero_coverage_gaps() {
    let base = repo_root().join("tests/fixtures/crossservice_grpc/basic");
    let client_root = base.join("client_service/src");
    let bad_contract =
        repo_root().join("tests/fixtures/crossservice_grpc/malformed_proto/bad.proto");

    let exe = env!("CARGO_BIN_EXE_flowscope");
    let output = Command::new(exe)
        .current_dir(repo_root())
        .arg("scan")
        .arg("--source-mode")
        .arg("all-params")
        .arg(&client_root)
        .arg("--contract")
        .arg(&bad_contract)
        .output()
        .expect("failed to execute flowscope binary");

    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unavailable contract") || stderr.contains("skipping"),
        "expected a warning about the unavailable contract, got stderr: {stderr}"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let sarif: Value = serde_json::from_str(&stdout).expect("valid SARIF JSON");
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
        "a malformed proto contract must never become a coverage gap, got: {notifications:?}"
    );
}

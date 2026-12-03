//! Phase 5 (specs/008-cross-service-http-taint), FR-007, Clarifications: a Swagger 2.0 (out of
//! dialect scope) contract is treated as unavailable — no crash, no coverage-gap notification,
//! calls fall through to the unresolved default.
#[path = "../common/mod.rs"]
mod common;

use common::repo_root;

#[test]
fn swagger_2_0_contract_is_unavailable_not_a_crash_or_coverage_gap() {
    let base = repo_root().join("tests/fixtures/crossservice/malformed_contract");
    let order_root = base.join("order_service/src");
    let contract = base.join("swagger2.openapi.yaml");

    let exe = env!("CARGO_BIN_EXE_flowscope");
    let output = std::process::Command::new(exe)
        .current_dir(repo_root())
        .arg("scan")
        .arg("--source-mode")
        .arg("all-params")
        .arg(&order_root)
        .arg("--contract")
        .arg(&contract)
        .output()
        .expect("failed to execute flowscope binary");

    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unavailable contract") || stderr.contains("skipping"),
        "expected a warning about the unavailable contract, got stderr: {stderr}"
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let sarif: serde_json::Value = serde_json::from_str(&stdout).expect("valid SARIF JSON");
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
        "a Swagger 2.0 contract must never become a coverage gap, got: {notifications:?}"
    );
}

//! Phase 5 (specs/008-cross-service-http-taint), User Story 2, Acceptance Scenario 2: a callee's
//! handler that fully sanitizes the data it receives before using it in what would otherwise be a
//! dangerous operation produces no finding.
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
fn handler_side_sanitizer_before_sink_suppresses_the_finding() {
    let base = repo_root().join("tests/fixtures/crossservice/sanitized_by_handler");
    let order_root = base.join("order_service/src");
    let shipping_root = base.join("shipping_service/src");
    let contract = base.join("shipping.openapi.yaml");

    let sarif = run_scan_with_contract(&[&order_root, &shipping_root], &contract);

    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.iter().all(|r| {
            !(r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'entry'")))
        }),
        "expected no CWE-078 finding attributed to 'entry' once the handler's own shlex.quote \
         sanitizes the value before its sink, got: {results:?}"
    );
}

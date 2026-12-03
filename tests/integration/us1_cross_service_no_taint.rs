//! Phase 5 (specs/008-cross-service-http-taint), User Story 1, Acceptance Scenario 3: an HTTP
//! call whose target endpoint is never actually reached by untrusted data produces no finding for
//! that call, mirroring Phase 1-4's own equivalent same-file/cross-file/cross-package checks.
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
fn call_with_only_a_literal_argument_produces_no_cross_service_finding() {
    let base = repo_root().join("tests/fixtures/crossservice/no_taint");
    let order_root = base.join("order_service/src");
    let shipping_root = base.join("shipping_service/src");
    let contract = base.join("shipping.openapi.yaml");

    let sarif = run_scan_with_contract(&[&order_root, &shipping_root], &contract);

    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let entry_finding = results.iter().find(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'entry'"))
    });
    assert!(
        entry_finding.is_none(),
        "expected no CWE-078 finding attributed to 'entry' (only a literal argument reaches \
         the handler), got: {results:?}"
    );

    assert!(
        results.iter().any(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'handler'"))
        }),
        "expected handler's own standalone finding to still exist, got: {results:?}"
    );
}

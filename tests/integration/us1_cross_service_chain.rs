//! Phase 5 (specs/008-cross-service-http-taint), User Story 1, Acceptance Scenario 2: a chain of
//! three services connected by shared OpenAPI contracts produces a finding whose path spans all
//! three, in call order — the any-depth transitive composition Phase 2-4 already guarantee, now
//! extended across service boundaries.
#[path = "../common/mod.rs"]
mod common;

use std::path::Path;
use std::process::Command;

use serde_json::Value;

use common::repo_root;

fn run_scan_with_contracts(paths: &[&Path], contracts: &[&Path]) -> Value {
    let exe = env!("CARGO_BIN_EXE_flowscope");
    let mut cmd = Command::new(exe);
    cmd.current_dir(repo_root()).arg("scan").arg("--source-mode").arg("all-params").args(paths);
    for c in contracts {
        cmd.arg("--contract").arg(c);
    }
    let output = cmd.output().expect("failed to execute flowscope binary");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("stdout was not valid JSON: {e}\nstdout: {stdout}\nstderr: {stderr}")
    })
}

#[test]
fn three_service_chain_produces_a_finding_spanning_all_three() {
    let base = repo_root().join("tests/fixtures/crossservice/chain");
    let order_root = base.join("order/src");
    let shipping_root = base.join("shipping/src");
    let carrier_root = base.join("carrier/src");
    let shipping_contract = base.join("shipping.openapi.yaml");
    let carrier_contract = base.join("carrier.openapi.yaml");

    let sarif = run_scan_with_contracts(
        &[&order_root, &shipping_root, &carrier_root],
        &[&shipping_contract, &carrier_contract],
    );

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
    let files: std::collections::HashSet<&str> = locations
        .iter()
        .map(|l| {
            l["location"]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
        })
        .collect();
    assert!(files.iter().any(|f| f.ends_with("entry.py")));
    assert!(files.iter().any(|f| f.ends_with("relay.py")));
    assert!(files.iter().any(|f| f.ends_with("handler.py")));
}

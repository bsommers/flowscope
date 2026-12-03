//! Phase 5 Part 2 (specs/009-cross-service-grpc-taint), User Story 1, Scenario 2:
//! A multi-hop cross-service chain combining HTTP and gRPC contracts.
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
fn multi_service_http_grpc_chain_produces_a_finding_spanning_all_services() {
    let base = repo_root().join("tests/fixtures/crossservice_grpc/chain");
    let root_a = base.join("service_a/src");
    let root_b = base.join("service_b/src");
    let root_c = base.join("service_c/src");
    let openapi = base.join("worker.openapi.yaml");
    let proto = base.join("exec.proto");

    let sarif = run_scan_with_contracts(&[&root_a, &root_b, &root_c], &[&openapi, &proto]);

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
    assert!(
        files.iter().any(|f| f.ends_with("gateway.py")),
        "expected a step in gateway.py, got files: {files:?}"
    );
    assert!(
        files.iter().any(|f| f.ends_with("worker.py")),
        "expected a step in worker.py, got files: {files:?}"
    );
    assert!(
        files.iter().any(|f| f.ends_with("executor.py")),
        "expected a step in executor.py, got files: {files:?}"
    );
}

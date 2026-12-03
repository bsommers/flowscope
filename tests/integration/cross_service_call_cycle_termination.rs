//! Phase 5 (specs/008-cross-service-http-taint), FR-005: two services whose contract-linked calls
//! cycle between them must not fail to terminate or crash the scan — the cross-service analog of
//! Phase 3/4's own same-scan and cross-package import-cycle handling.
#[path = "../common/mod.rs"]
mod common;

use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use common::repo_root;

#[test]
fn cross_service_call_cycle_terminates_and_still_finds_the_reachable_sink() {
    let base = repo_root().join("tests/fixtures/crossservice/call_cycle");
    let a_root = base.join("a/src");
    let b_root = base.join("b/src");
    let a_contract = base.join("a.openapi.yaml");
    let b_contract = base.join("b.openapi.yaml");

    let exe = env!("CARGO_BIN_EXE_flowscope");
    let mut cmd = Command::new(exe);
    cmd.current_dir(repo_root())
        .arg("scan")
        .arg("--source-mode")
        .arg("all-params")
        .arg(&a_root)
        .arg(&b_root)
        .arg("--contract")
        .arg(&a_contract)
        .arg("--contract")
        .arg(&b_contract);

    // `Command::output()` reads stdout/stderr concurrently with waiting on the child, so it
    // can't deadlock on a full pipe buffer the way polling `try_wait()` without draining the
    // pipe would - run it on its own thread purely so this test can still enforce a timeout.
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let result = cmd.output();
        let _ = tx.send(result);
    });

    let output = match rx.recv_timeout(Duration::from_secs(10)) {
        Ok(result) => result.expect("failed to execute flowscope binary"),
        Err(_) => panic!("flowscope did not terminate within 10s on a cross-service call cycle"),
    };

    assert!(
        output.status.success() || output.status.code() == Some(1),
        "expected a normal exit code, got: {:?}",
        output.status
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let sarif: serde_json::Value = serde_json::from_str(&stdout).expect("valid SARIF JSON");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.iter().any(|r| r["ruleId"] == "CWE-078"),
        "expected the reachable os.system(request) call to still be found, got: {results:?}"
    );
}

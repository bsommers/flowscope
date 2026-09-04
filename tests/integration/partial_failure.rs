//! Foundational: FR-008, SC-005 — one unparseable file plus one well-formed file in the same
//! invocation exits 0 and still reports the well-formed file's result.
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan, synth_python_dir};

#[test]
fn bad_file_does_not_block_the_rest_of_the_run() {
    let good = synth_python_dir("cwe-078-os-command-injection").join("vuln_variant_1.py");
    let bad = common::repo_root().join("tests/fixtures/edge_cases/syntax_error.py");

    let outcome = run_scan(&[&bad, &good]);

    assert_eq!(outcome.exit_code, 0, "a partial failure must still exit 0");
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "the well-formed file's finding must still be reported"
    );
    assert!(
        !outcome.stderr.is_empty(),
        "the parse failure should be surfaced as a warning"
    );

    let notifications = &outcome.sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"];
    assert!(
        notifications.is_array(),
        "the scan error should also appear in the SARIF output itself"
    );
    assert!(!notifications.as_array().unwrap().is_empty());
}

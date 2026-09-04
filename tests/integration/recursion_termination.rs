//! FR-005: same-file functions that call each other, directly or mutually recursively, must not
//! fail to terminate or crash the scan. `common::run_scan` has no built-in timeout, so this test
//! relies on the whole `cargo test` process-level timeout to fail loudly if this ever hangs —
//! its real purpose is documented by `engine::summary::tests::mutual_recursion_forms_one_scc_of_size_two`
//! and `mutual_recursion_terminates_and_produces_no_coverage_gap` (unit tests, `src/engine/summary.rs`),
//! which prove termination directly; this is the black-box, end-to-end confirmation.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn mutual_recursion_terminates_and_still_finds_the_reachable_sink() {
    let file = repo_root().join("tests/fixtures/interprocedural/mutual_recursion.py");
    let outcome = run_scan(&[&file]);

    assert!(
        outcome.exit_code == 0 || outcome.exit_code == 1,
        "expected a normal exit code, got {}",
        outcome.exit_code
    );
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.iter().any(|r| r["ruleId"] == "CWE-078"),
        "expected the reachable os.system(x) call to still be found, got: {results:?}"
    );
}

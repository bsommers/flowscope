//! Phase 4 (specs/007-cross-module-interprocedural-taint), FR-008: two workspace packages
//! importing from each other must not fail to terminate or crash the scan — the cross-package
//! analog of Phase 3's own cross-file import-cycle fixture. `common::run_scan` has no built-in
//! timeout, so this test relies on the whole `cargo test` process-level timeout to fail loudly if
//! this ever hangs.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn cross_package_import_cycle_terminates_and_still_finds_the_reachable_sink() {
    let base = repo_root().join("tests/fixtures/crossmodule/import_cycle/packages");
    let a_root = base.join("a/src");
    let b_root = base.join("b/src");
    let outcome = run_scan(&[&a_root, &b_root]);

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

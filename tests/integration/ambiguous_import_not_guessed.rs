//! FR-004: an import whose module path matches more than one scanned file (here, both
//! `utils.py` and `utils/__init__.py` satisfy `from utils import helper`) resolves to
//! unresolved, never guessed — `entry.py`'s call must not get a composed cross-file finding
//! through either candidate.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn ambiguous_import_target_is_never_guessed() {
    let dir = repo_root().join("tests/fixtures/crossfile/ambiguous_import");
    let outcome = run_scan(&[&dir]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();

    let attributed_to_entry = results.iter().any(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'entry'"))
    });
    assert!(
        !attributed_to_entry,
        "an ambiguous import must never be guessed; entry() must not get a composed finding, \
         got: {results:?}"
    );

    // utils.py's own helper() still gets its unrelated, unaffected standalone finding (Phase 1/2
    // behavior — its own parameter is unconditionally a source when analyzed on its own),
    // confirming the ambiguity affected only cross-file composition, not standalone analysis.
    let standalone_helper_finding = results.iter().any(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'helper'"))
    });
    assert!(
        standalone_helper_finding,
        "expected utils.py's helper() to still get its own standalone finding, got: {results:?}"
    );
}

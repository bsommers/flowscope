//! User Story 2 (spec.md), Acceptance Scenario 2: a same-file helper that fully sanitizes an
//! untrusted argument before returning it produces no cross-function finding for the caller's
//! use of that sanitized return value — this is the false positive Phase 1's old conservative
//! default (always assume a call's return is tainted if any argument is) would have produced,
//! now fixed by precise `FunctionSummary` composition (research.md #1).
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn helper_sanitizing_before_return_produces_no_finding_for_the_caller() {
    let file = repo_root().join("tests/fixtures/interprocedural/helper_sanitizes_before_return.py");
    let outcome = run_scan(&[&file]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let cwe_078: Vec<&serde_json::Value> = results
        .iter()
        .filter(|r| r["ruleId"] == "CWE-078")
        .collect();
    assert!(
        cwe_078.is_empty(),
        "sanitize() returns shlex.quote(value); entry() only ever uses that sanitized return \
         value, so no CWE-078 finding is expected, got: {cwe_078:?}"
    );
}

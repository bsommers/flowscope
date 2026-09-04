//! User Story 2 (spec.md), Acceptance Scenario 3: a same-file helper that sanitizes only one of
//! two parameters still produces a finding when the caller's untrusted data reaches the
//! unsanitized parameter — per-parameter precision, not an all-or-nothing summary.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn unsanitized_parameter_still_flags_through_composition() {
    let file = repo_root().join("tests/fixtures/interprocedural/partial_parameter_sanitization.py");
    let outcome = run_scan(&[&file]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let attributed_to_entry = results.iter().any(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'entry'"))
    });
    assert!(
        attributed_to_entry,
        "entry()'s y reaches helper's unsanitized parameter b; expected a composed CWE-078 \
         finding attributed to 'entry', got: {results:?}"
    );

    // helper(a, b) also gets its own standalone finding (Phase 1's unchanged per-function model
    // — its own parameter b is unconditionally a source when analyzed on its own).
    let attributed_to_helper = results.iter().any(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'helper'"))
    });
    assert!(
        attributed_to_helper,
        "expected helper()'s own standalone finding too, got: {results:?}"
    );
}

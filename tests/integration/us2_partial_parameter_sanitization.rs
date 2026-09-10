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

    assert_eq!(
        results.len(),
        1,
        "multiple paths to the exact same sink line aggregate into 1 result"
    );
    let code_flow = results[0]["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();
    assert!(
        code_flow.iter().any(|loc| {
            loc["location"]["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'helper'"))
        }),
        "expected codeFlow trace to reach helper, got: {code_flow:?}"
    );
}

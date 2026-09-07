//! Phase 5 (specs/008-cross-service-http-taint), User Story 1, Acceptance Scenario 4: an HTTP
//! call that cannot be linked to a handler because no contract was supplied falls through to
//! Phase 1-4's existing unresolved-call default — never guessed, never fabricated, never silently
//! dropped, and never a crash or coverage gap on its own.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn cross_service_call_without_a_contract_is_unresolved_not_fabricated() {
    let base = repo_root().join("tests/fixtures/crossservice/http_basic");
    let order_root = base.join("order_service/src");
    let shipping_root = base.join("shipping_service/src");

    // No --contract flag at all - the exact same fixture as T012's own test, but without the
    // link this feature needs to compose a cross-service finding.
    let outcome = run_scan(&[&order_root, &shipping_root]);

    assert_eq!(outcome.exit_code, 0);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let entry_finding = results.iter().find(|r| {
        r["ruleId"] == "CWE-078"
            && r["message"]["text"]
                .as_str()
                .is_some_and(|m| m.contains("in function 'entry'"))
    });
    assert!(
        entry_finding.is_none(),
        "expected no cross-service finding without a contract to link the call, got: {results:?}"
    );

    // handler's own standalone finding still exists - it's independently analyzed regardless.
    assert!(
        results.iter().any(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'handler'"))
        }),
        "expected handler's own standalone finding to still exist, got: {results:?}"
    );

    let notifications = &outcome.sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"];
    let has_coverage_gap = notifications
        .as_array()
        .map(|arr| {
            arr.iter()
                .any(|n| n["descriptor"]["id"] == "flowscope/coverage-gap")
        })
        .unwrap_or(false);
    assert!(
        !has_coverage_gap,
        "an unlinked cross-service call must never become a coverage gap, got: {notifications:?}"
    );
}

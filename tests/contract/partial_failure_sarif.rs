//! FR-008's SARIF-level representation: a per-file scan error appears as a
//! `toolExecutionNotification`, not a fatal error and not a `result`.
#[path = "../common/mod.rs"]
mod common;

use common::run_scan;

#[test]
fn scan_error_appears_as_a_tool_execution_notification() {
    let bad = common::repo_root().join("tests/fixtures/edge_cases/syntax_error.py");
    let outcome = run_scan(&[&bad]);

    assert_eq!(
        outcome.exit_code, 1,
        "every requested file failing to parse exits 1"
    );

    let notifications = outcome.sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    assert_eq!(notifications.len(), 1);
    assert!(notifications[0]["message"]["text"].is_string());
    assert!(
        notifications[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .contains("syntax_error.py")
    );

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.is_empty(),
        "an unparseable file must not produce a result"
    );
}

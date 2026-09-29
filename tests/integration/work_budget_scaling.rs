//! Integration test for dynamic work budget scaling.
//! Verifies that complex nested control-flow graphs converge without
//! exceeding the work budget and without emitting coverage gap notifications.

#[path = "../common/mod.rs"]
mod common;

use common::run_scan;

#[test]
fn test_work_budget_scaling_on_complex_cfgs() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let file_path = dir.path().join("complex_pipeline.py");

    let mut py_code = String::from("import os\n\n");
    // Generate 10 interconnected functions forming an interprocedural chain
    for i in 0..10 {
        py_code.push_str(&format!(
            "def step_{i}(data):\n    res = data\n    if len(str(res)) > 0:\n        res = str(res) + '_{i}'\n    for item in [res]:\n        if item != 'skip':\n            res = str(res) + '-proc'\n"
        ));
        if i > 0 {
            py_code.push_str(&format!("    return step_{}(res)\n\n", i - 1));
        } else {
            py_code.push_str("    return res\n\n");
        }
    }
    py_code.push_str(
        "def entrypoint(user_input):\n    clean = user_input\n    return step_9(clean)\n",
    );

    std::fs::write(&file_path, &py_code).expect("write python file");
    let outcome = run_scan(&[&file_path]);

    // Check SARIF notifications: there should be 0 work budget exceeded coverage gaps
    let notifications = outcome.sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array();

    if let Some(notes) = notifications {
        let budget_exceeded = notes.iter().any(|n| {
            n["message"]["text"]
                .as_str()
                .map(|m| m.contains("work budget exceeded"))
                .unwrap_or(false)
        });
        assert!(
            !budget_exceeded,
            "Complex CFG chain should converge without work budget exceeded notifications"
        );
    }
}

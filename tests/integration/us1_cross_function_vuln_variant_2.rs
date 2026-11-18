//! User Story 1 (spec.md), Acceptance Scenarios 1 & 2: every in-scope CWE's `vuln_variant_2.py`
//! synth fixture (already present, a same-file caller/helper pair) produces a finding whose
//! `codeFlows` path descends into the callee's real function — not Phase 1's old opaque
//! single-step "call is tainted" approximation (research.md #1).
#[path = "../common/mod.rs"]
mod common;

use common::{run_scan, synth_python_dir};

// CWE-079 is deliberately excluded: its sink pattern *is* the function's return value
// (`Pattern::ReturnValue`), so "reaches a sink" and "reaches the return value" are the same
// fact for that CWE — composing it as a call-site sink hit the way the other 8 CWEs' genuine
// action-sinks (os.system, eval, cursor.execute, ...) compose would wrongly manufacture a new
// finding at every caller of a function whose return is CWE-079-tainted, regardless of whether
// the caller does anything CWE-079-relevant with it (verified in
// `cwe_079_return_value_sink_does_not_compose_across_a_forwarding_caller` below).
const IN_SCOPE_CWES: &[(&str, &str)] = &[
    ("CWE-020", "cwe-020-improper-input-validation"),
    ("CWE-022", "cwe-022-path-traversal"),
    ("CWE-078", "cwe-078-os-command-injection"),
    ("CWE-089", "cwe-089-sql-injection"),
    ("CWE-094", "cwe-094-code-injection"),
    ("CWE-434", "cwe-434-unrestricted-file-upload"),
    ("CWE-502", "cwe-502-deserialization-of-untrusted-data"),
    ("CWE-918", "cwe-918-ssrf"),
];

#[test]
fn every_in_scope_cwe_composes_a_real_cross_function_path() {
    for (cwe_id, dir_name) in IN_SCOPE_CWES {
        let file = synth_python_dir(dir_name).join("vuln_variant_2.py");
        let outcome = run_scan(&[&file]);

        let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
        let finding = results
            .iter()
            .find(|r| r["ruleId"] == *cwe_id)
            .unwrap_or_else(|| {
                panic!(
                    "expected a {cwe_id} finding for {dir_name}/vuln_variant_2.py, got: {results:?}"
                )
            });

        let locations = finding["codeFlows"][0]["threadFlows"][0]["locations"]
            .as_array()
            .unwrap();
        let messages: Vec<&str> = locations
            .iter()
            .map(|l| l["location"]["message"]["text"].as_str().unwrap())
            .collect();

        // A real cross-function path names more than one distinct function across its steps —
        // Phase 1's old conservative-default path stayed entirely within the caller's own
        // function (a single opaque "call is tainted" step), never actually citing the callee.
        let distinct_functions: std::collections::HashSet<&str> =
            messages.iter().filter_map(|m| function_name(m)).collect();
        assert!(
            distinct_functions.len() >= 2,
            "{cwe_id}/{dir_name}: expected a path spanning >=2 functions, got messages: {messages:?}"
        );
    }
}

#[test]
fn cwe_079_return_value_sink_composes_across_a_forwarding_caller_once() {
    // render_greeting(username): return _build_greeting_html(username) -- forwards the tainted
    // value into a callee whose return is a sink (P1.1: call-sink composition now also runs for
    // return-value-sink CWEs). The forwarding caller gets exactly one composed finding (the
    // `Stmt::Return` handling must not add a second one) plus the callee's own standalone one.
    let file = synth_python_dir("cwe-079-cross-site-scripting").join("vuln_variant_2.py");
    let outcome = run_scan(&[&file]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();

    let cwe_079: Vec<&serde_json::Value> = results
        .iter()
        .filter(|r| r["ruleId"] == "CWE-079")
        .collect();
    assert_eq!(
        cwe_079.len(),
        2,
        "expected the callee's standalone finding plus one composed caller finding, got: {results:?}"
    );
    for f in &cwe_079 {
        let code_flow = f["codeFlows"][0]["threadFlows"][0]["locations"]
            .as_array()
            .unwrap();
        assert!(
            code_flow.iter().any(|loc| {
                loc["location"]["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function '_build_greeting_html'"))
            }),
            "expected codeFlow trace to reach _build_greeting_html, got: {code_flow:?}"
        );
    }
}

/// Extracts the function name from a `"... (in function 'name', file 'path')"` message, per
/// `sarif::serialize::finding_to_result`'s embedding convention (Phase 3,
/// specs/005-cross-file-interprocedural-taint, appends `, file '...'` after the function name).
fn function_name(message: &str) -> Option<&str> {
    let start = message.find("(in function '")? + "(in function '".len();
    let rest = &message[start..];
    let end = rest.find('\'')?;
    Some(&rest[..end])
}

//! CWE-918 (Server-Side Request Forgery).
//!
//! Like CWE-434, the negative sample here is **expected to still be flagged** — see
//! `rules/python/cwe-918.yaml`'s disclosed limitation: the guard validates the *parsed
//! hostname*, but the sink is called with the *original URL parameter*, which is never
//! cleared.
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan, synth_python_dir};

fn dir() -> std::path::PathBuf {
    synth_python_dir("cwe-918-ssrf")
}

#[test]
fn negative_sample_is_soundly_flagged_per_disclosed_limitation() {
    let outcome = run_scan(&[&dir().join("negative_1.py")]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-918"),
        "expected: the guard validates a derived hostname, not the url parameter that reaches \
         the sink — see rules/python/cwe-918.yaml"
    );
}

#[test]
fn vuln_variant_1_flagged_method_on_call_result() {
    // urlopen(url).read() — exercises CallTarget::MethodOnExpr (ir::parser).
    let outcome = run_scan(&[&dir().join("vuln_variant_1.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-918"));
}

#[test]
fn vuln_variant_2_flagged() {
    let outcome = run_scan(&[&dir().join("vuln_variant_2.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-918"));
}

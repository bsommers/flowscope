//! FR-005: each call site of an imported function is evaluated independently, using that call
//! site's actual arguments — a tainted call site must not cause a finding to also be attributed
//! to a *different*, non-tainted call site of the same imported function.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn tainted_cross_file_call_site_does_not_leak_onto_the_untainted_one() {
    // entry() calls run(host) [tainted, imported from utils.py] and run("localhost") [not
    // tainted]. Only one composed finding, attributed to entry, is expected — not two.
    let dir = repo_root().join("tests/fixtures/crossfile/independent_call_sites");
    let outcome = run_scan(&[&dir]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let entry_findings: Vec<&serde_json::Value> = results
        .iter()
        .filter(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'entry'"))
        })
        .collect();
    assert_eq!(
        entry_findings.len(),
        1,
        "expected exactly one composed finding attributed to 'entry' (from the tainted call \
         site only), got: {entry_findings:?}"
    );
}

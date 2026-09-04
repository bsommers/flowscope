//! FR-004: each call site of a same-file helper is evaluated independently, using that call
//! site's actual arguments — a tainted call site must not cause a finding to also be attributed
//! to a *different*, non-tainted call site of the same helper.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn tainted_call_site_does_not_leak_a_second_finding_onto_the_untainted_one() {
    // entry() calls run(host) [tainted] and run("localhost") [not tainted]. Only one composed
    // finding, attributed to entry, is expected — not two.
    let file = repo_root().join("tests/fixtures/interprocedural/independent_call_sites.py");
    let outcome = run_scan(&[&file]);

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

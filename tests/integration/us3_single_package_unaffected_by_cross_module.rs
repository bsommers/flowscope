//! Phase 4 (specs/007-cross-module-interprocedural-taint), User Story 3, Acceptance Scenario 2:
//! a finding entirely within one package is unaffected by this feature. Two angles: (1) a truly
//! single-root invocation produces byte-identical message text to Phase 3 (no package clause at
//! all — research.md #6's `roots.len() > 1` gate); (2) within a multi-root scan, a same-package
//! (non-crossing) finding's own steps all report one consistent package label, not different
//! values for what is really one package.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn single_root_invocation_has_no_package_clause_in_the_message() {
    let dir = repo_root().join("tests/fixtures/crossfile/from_import");
    let outcome = run_scan(&[&dir]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    for result in results {
        let locations = result["codeFlows"][0]["threadFlows"][0]["locations"]
            .as_array()
            .unwrap();
        for location in locations {
            let text = location["location"]["message"]["text"].as_str().unwrap();
            assert!(
                !text.contains("package"),
                "a single-root scan must produce byte-identical message text to Phase 3 (no \
                 package clause), got: {text}"
            );
        }
    }
}

#[test]
fn a_same_package_finding_within_a_multi_root_scan_reports_one_consistent_package() {
    let base = repo_root().join("tests/fixtures/crossmodule/chain/packages");
    let app_root = base.join("app/src");
    let forward_root = base.join("forward/src");
    let sink_root = base.join("sink/src");
    let outcome = run_scan(&[&app_root, &forward_root, &sink_root]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    // `run_ping` in sink.py is also analyzed as its own standalone entry point (Phase 1's
    // conservative "any parameter is untrusted" model) — a single-function finding entirely
    // within the `sink` package, even though this scan spans three roots.
    let finding = results
        .iter()
        .find(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'run_ping'"))
        })
        .unwrap_or_else(|| {
            panic!("expected run_ping's own standalone finding to exist, got: {results:?}")
        });

    let locations = finding["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();
    let messages: Vec<&str> = locations
        .iter()
        .map(|l| l["location"]["message"]["text"].as_str().unwrap())
        .collect();
    assert!(
        messages.iter().all(|m| m.contains("sink")),
        "expected every step of this same-package finding to report the same 'sink' package, \
         got: {messages:?}"
    );
}

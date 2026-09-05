//! User Story 1, Acceptance Scenario 4 (spec.md): a depth-3 import chain (`entry.py` imports from
//! `forward.py`, which imports from `sink.py`) produces one finding whose path spans all three
//! files, in call order — the same any-depth transitive composition Phase 2 already guarantees
//! within one file, now extended across files.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn depth_three_import_chain_produces_a_finding_spanning_all_three_files() {
    let dir = repo_root().join("tests/fixtures/crossfile/chain");
    let outcome = run_scan(&[&dir]);

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let finding = results
        .iter()
        .find(|r| {
            r["ruleId"] == "CWE-078"
                && r["message"]["text"]
                    .as_str()
                    .is_some_and(|m| m.contains("in function 'entry'"))
        })
        .unwrap_or_else(|| {
            panic!("expected a CWE-078 finding attributed to 'entry', got: {results:?}")
        });

    let locations = finding["codeFlows"][0]["threadFlows"][0]["locations"]
        .as_array()
        .unwrap();
    let files: Vec<&str> = locations
        .iter()
        .map(|l| {
            l["location"]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
        })
        .collect();
    for expected in ["entry.py", "forward.py", "sink.py"] {
        assert!(
            files.iter().any(|f| f.ends_with(expected)),
            "expected a step in {expected}, got files: {files:?}"
        );
    }

    // True call order: entry.py's step(s) must precede forward.py's, which must precede
    // sink.py's.
    let first_index = |suffix: &str| files.iter().position(|f| f.ends_with(suffix)).unwrap();
    assert!(first_index("entry.py") < first_index("forward.py"));
    assert!(first_index("forward.py") < first_index("sink.py"));
}

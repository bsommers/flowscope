//! User Story 3, Acceptance Scenario 1 (spec.md): a cross-file finding's path names both the
//! file and the function for every step, in true call order, with no step omitted.
#[path = "../common/mod.rs"]
mod common;

use common::{repo_root, run_scan};

#[test]
fn every_step_of_a_cross_file_finding_names_both_file_and_function() {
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
    assert!(
        locations.len() >= 4,
        "expected at least source, crossing x2, sink across 3 files, got: {locations:?}"
    );

    let expected_functions = ["entry", "forward", "run_ping"];
    let expected_files = ["entry.py", "forward.py", "sink.py"];

    for loc in locations {
        let uri = loc["location"]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap();
        let message = loc["location"]["message"]["text"].as_str().unwrap();
        assert!(
            expected_files.iter().any(|f| uri.ends_with(f)),
            "step uri {uri} did not name one of the expected files"
        );
        assert!(
            expected_functions
                .iter()
                .any(|f| message.contains(&format!("in function '{f}'"))),
            "step message {message:?} did not name one of the expected functions"
        );
        // The message's embedded file must agree with the step's own artifactLocation.uri.
        let file_name = std::path::Path::new(uri)
            .file_name()
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            message.contains(&format!("file '{uri}'"))
                || message.contains(&format!("/{file_name}'")),
            "step message {message:?} did not embed the same file as its uri {uri:?}"
        );
    }

    // True call order: entry.py's step(s) precede forward.py's, which precede sink.py's.
    let files: Vec<&str> = locations
        .iter()
        .map(|l| {
            l["location"]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap()
        })
        .collect();
    let first_index = |suffix: &str| files.iter().position(|f| f.ends_with(suffix)).unwrap();
    assert!(first_index("entry.py") < first_index("forward.py"));
    assert!(first_index("forward.py") < first_index("sink.py"));
}

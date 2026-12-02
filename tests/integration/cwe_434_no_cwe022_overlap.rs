//! TRUTH-03 (Phase 7) regression: a CWE-434 finding at a write-mode `open()` sink must not also
//! carry a CWE-022 label at the same line.
//!
//! Evidence gathered for this phase (see `.planning/phases/07-real-world-cve-ground-truth/
//! 07-SUMMARY.md`'s "CWE-434 decision" section): `rules/python/cwe-434.yaml` and
//! `rules/python/cwe-022.yaml` both carry a stale comment claiming "a fixture matching one
//! commonly matches both — verified, expected, not a bug." That was true when the comment was
//! written, but `is_write_mode_open`'s exclusion in `src/engine/propagate/sinks.rs`
//! (`ctx.cwe_id != "CWE-022" || name != "open" || !is_write_mode_open(args)`) already stops
//! CWE-022 from firing on a write-mode `open()` call — the *rule/engine* side of TRUTH-03 is
//! already correct and this test pins that down as a regression; only the stale YAML comments
//! (not touched by this phase — out of this plan's `src/report/compare.rs` + `eval/` scope)
//! were wrong.
#[path = "../common/mod.rs"]
mod common;

use common::{run_scan, synth_python_dir};

/// Returns every `(ruleId, startLine)` pair in a SARIF document's primary locations.
fn rule_lines(sarif: &serde_json::Value) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    for run in sarif["runs"].as_array().expect("runs array") {
        for result in run["results"].as_array().expect("results array") {
            let rule_id = result["ruleId"].as_str().expect("ruleId").to_string();
            let line = result["locations"][0]["physicalLocation"]["region"]["startLine"]
                .as_i64()
                .expect("startLine");
            out.push((rule_id, line));
        }
    }
    out
}

fn dir() -> std::path::PathBuf {
    synth_python_dir("cwe-434-unrestricted-file-upload")
}

#[test]
fn cwe_434_gold_line_does_not_also_carry_cwe_022() {
    let outcome = run_scan(&[&dir().join("vuln_variant_1.py")]);
    let lines = rule_lines(&outcome.sarif);

    let cwe_434_lines: Vec<i64> = lines
        .iter()
        .filter(|(r, _)| r == "CWE-434")
        .map(|(_, l)| *l)
        .collect();
    assert!(
        !cwe_434_lines.is_empty(),
        "expected at least one CWE-434 finding in {:?}",
        lines
    );

    for &gold_line in &cwe_434_lines {
        assert!(
            !lines.iter().any(|(r, l)| r == "CWE-022" && *l == gold_line),
            "CWE-434 finding at line {gold_line} must not also carry a CWE-022 label at the \
             same line (TRUTH-03); full result set: {lines:?}"
        );
    }
}

#[test]
fn cwe_434_join_fixture_gold_line_does_not_also_carry_cwe_022() {
    let fixture = common::repo_root()
        .join("tests/fixtures/edge_cases/cwe_434_join/join_unvalidated.py");
    let outcome = run_scan(&[&fixture]);
    let lines = rule_lines(&outcome.sarif);

    let cwe_434_lines: Vec<i64> = lines
        .iter()
        .filter(|(r, _)| r == "CWE-434")
        .map(|(_, l)| *l)
        .collect();
    assert!(
        !cwe_434_lines.is_empty(),
        "expected at least one CWE-434 finding in {:?}",
        lines
    );
    for &gold_line in &cwe_434_lines {
        assert!(
            !lines.iter().any(|(r, l)| r == "CWE-022" && *l == gold_line),
            "CWE-434 finding at line {gold_line} must not also carry a CWE-022 label at the \
             same line (TRUTH-03); full result set: {lines:?}"
        );
    }
}

//! User Story 2: Omission of taxa for unmapped CWEs and standard SARIF consumption.
//! (specs/002-capec-attack-annotation)

#[path = "../common/mod.rs"]
mod common;

use common::{run_raw_with_env, run_scan_with_env, synth_python_dir};
use std::fs;

#[test]
fn unmapped_cwe_cleanly_omits_taxa_in_sarif() {
    let file = synth_python_dir("cwe-078-os-command-injection").join("vuln_variant_1.py");

    let temp_empty_mapping = std::env::temp_dir().join(format!(
        "flowscope_empty_mapping_{}.json",
        std::process::id()
    ));
    fs::write(
        &temp_empty_mapping,
        r#"{ "version": "test", "taxonomies": [], "mappings": [] }"#,
    )
    .unwrap();

    let env = &[(
        "FLOWSCOPE_MAPPINGS_PATH",
        temp_empty_mapping.to_str().unwrap(),
    )];
    let outcome = run_scan_with_env(&[&file], env);
    let _ = fs::remove_file(&temp_empty_mapping);

    assert_eq!(outcome.exit_code, 0);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let finding = results
        .iter()
        .find(|r| r["ruleId"] == "CWE-078")
        .expect("CWE-078 finding expected");

    // taxa field should be completely omitted from JSON object
    assert!(
        finding.get("taxa").is_none(),
        "taxa must be omitted when no mapping exists"
    );
}

#[test]
fn unmapped_cwe_omits_annotation_in_markdown_report() {
    let file = synth_python_dir("cwe-078-os-command-injection").join("vuln_variant_1.py");

    let temp_empty_mapping = std::env::temp_dir().join(format!(
        "flowscope_empty_mapping_md_{}.json",
        std::process::id()
    ));
    fs::write(
        &temp_empty_mapping,
        r#"{ "version": "test", "taxonomies": [], "mappings": [] }"#,
    )
    .unwrap();

    let env = &[(
        "FLOWSCOPE_MAPPINGS_PATH",
        temp_empty_mapping.to_str().unwrap(),
    )];
    let outcome = run_raw_with_env(
        &["scan", "--source-mode", "all-params", file.to_str().unwrap(), "--format", "markdown"],
        env,
    );
    let _ = fs::remove_file(&temp_empty_mapping);

    assert_eq!(outcome.exit_code, 0);
    assert!(
        !outcome.stdout.contains("MITRE ATT&CK / CAPEC"),
        "Markdown report should omit MITRE ATT&CK / CAPEC when unmapped"
    );
}

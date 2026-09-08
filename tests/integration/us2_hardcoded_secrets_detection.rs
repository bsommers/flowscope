//! Phase 7 Track A (specs/012-state-and-csrf-invariants), User Story 2:
//! Detect hardcoded credentials, secret keys, and API tokens (CWE-798).
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn hardcoded_secret_key_in_config_triggers_cwe798() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_secrets_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);
    let file_path = temp_dir.join("settings.py");
    let code = r#"
SECRET_KEY = "django-insecure-prod-key-xyz987654"
DB_PASSWORD = "supersecretpassword123!"
"#;
    fs::write(&file_path, code).expect("write file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-798"),
        "expected CWE-798 finding for hardcoded secrets, got: {:?}",
        outcome.sarif
    );

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let findings: Vec<_> = results
        .iter()
        .filter(|r| r["ruleId"] == "CWE-798")
        .collect();
    assert_eq!(findings.len(), 2);

    let taxa = findings[0]["taxa"].as_array().expect("taxa array");
    let capec = taxa.iter().find(|t| t["toolComponent"]["name"] == "CAPEC");
    let attack = taxa.iter().find(|t| t["toolComponent"]["name"] == "ATT&CK");
    assert!(capec.is_some(), "expected CAPEC taxon in CWE-798 finding");
    assert_eq!(capec.unwrap()["id"], "CAPEC-191");
    assert!(attack.is_some(), "expected ATT&CK taxon in CWE-798 finding");
    assert_eq!(attack.unwrap()["id"], "T1552");

    let _ = fs::remove_dir_all(&temp_dir);
}

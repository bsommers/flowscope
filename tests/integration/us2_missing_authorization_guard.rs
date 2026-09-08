//! Phase 6 (specs/011-framework-models-and-guard-invariants), User Story 2:
//! Detect sensitive state-mutating actions executed without authorization guard (CWE-862).
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn unguarded_sensitive_deletion_in_django_view_triggers_cwe862() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_cwe862_unguarded_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);
    let file_path = temp_dir.join("views.py");
    let code = r#"
def delete_user_account(request, user_id):
    User.objects.filter(id=user_id).delete()
    return "account deleted"
"#;
    fs::write(&file_path, code).expect("write file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-862"),
        "expected CWE-862 finding for unguarded delete in Django view, got: {:?}",
        outcome.sarif
    );

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let finding = results.iter().find(|r| r["ruleId"] == "CWE-862").unwrap();
    assert_eq!(finding["level"], "error");

    let taxa = finding["taxa"].as_array().expect("taxa array");
    let capec = taxa.iter().find(|t| t["toolComponent"]["name"] == "CAPEC");
    let attack = taxa.iter().find(|t| t["toolComponent"]["name"] == "ATT&CK");
    assert!(capec.is_some(), "expected CAPEC taxon in CWE-862 finding");
    assert_eq!(capec.unwrap()["id"], "CAPEC-180");
    assert!(attack.is_some(), "expected ATT&CK taxon in CWE-862 finding");
    assert_eq!(attack.unwrap()["id"], "T1078");

    let _ = fs::remove_dir_all(&temp_dir);
}

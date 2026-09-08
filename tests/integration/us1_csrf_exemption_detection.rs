//! Phase 7 Track A (specs/012-state-and-csrf-invariants), User Story 1:
//! Detect unguarded @csrf_exempt decorators on mutating web routes (CWE-352).
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn unguarded_csrf_exempt_endpoint_triggers_cwe352() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_csrf_exempt_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);
    let file_path = temp_dir.join("views.py");
    let code = r#"
@csrf_exempt
def process_order(request):
    return "order processed"
"#;
    fs::write(&file_path, code).expect("write file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-352"),
        "expected CWE-352 finding for unguarded @csrf_exempt in Django view, got: {:?}",
        outcome.sarif
    );

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let finding = results.iter().find(|r| r["ruleId"] == "CWE-352").unwrap();
    assert_eq!(finding["level"], "error");

    let taxa = finding["taxa"].as_array().expect("taxa array");
    let capec = taxa.iter().find(|t| t["toolComponent"]["name"] == "CAPEC");
    let attack = taxa.iter().find(|t| t["toolComponent"]["name"] == "ATT&CK");
    assert!(capec.is_some(), "expected CAPEC taxon in CWE-352 finding");
    assert_eq!(capec.unwrap()["id"], "CAPEC-62");
    assert!(attack.is_some(), "expected ATT&CK taxon in CWE-352 finding");
    assert_eq!(attack.unwrap()["id"], "T1204");

    let _ = fs::remove_dir_all(&temp_dir);
}

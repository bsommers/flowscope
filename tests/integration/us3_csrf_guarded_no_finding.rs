//! Phase 7 Track A (specs/012-state-and-csrf-invariants), User Story 3:
//! Verify that guarded CSRF exemptions and environment-loaded secrets emit no findings.
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn csrf_exempt_with_permission_required_decorator_has_no_cwe352_finding() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_csrf_guarded_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);
    let file_path = temp_dir.join("views.py");
    let code = r#"
@csrf_exempt
@permission_required("orders.process_order")
def process_order(request):
    return "order processed"
"#;
    fs::write(&file_path, code).expect("write file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-352"),
        "did not expect CWE-352 finding when @permission_required is present, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn environment_derived_credentials_emit_no_cwe798_finding() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_env_secrets_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);
    let file_path = temp_dir.join("settings.py");
    let code = r#"
import os

SECRET_KEY = os.environ.get("SECRET_KEY")
API_KEY = ""
PASSWORD = "changeme"
"#;
    fs::write(&file_path, code).expect("write file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-798"),
        "did not expect CWE-798 finding for environment-derived or placeholder credentials, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

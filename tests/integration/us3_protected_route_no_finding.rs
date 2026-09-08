//! Phase 6 (specs/011-framework-models-and-guard-invariants), User Story 3:
//! Recognize framework authorization decorators, dependency injection guards, and condition checks.
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn django_view_with_permission_required_decorator_has_no_cwe862_finding() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_cwe862_perm_req_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);
    let file_path = temp_dir.join("views.py");
    let code = r#"
@permission_required("auth.delete_user")
def delete_user_account(request, user_id):
    User.objects.filter(id=user_id).delete()
    return "account deleted"
"#;
    fs::write(&file_path, code).expect("write file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-862"),
        "did not expect CWE-862 finding for protected Django view, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn django_view_with_explicit_perm_check_has_no_cwe862_finding() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_cwe862_explicit_perm_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);
    let file_path = temp_dir.join("views.py");
    let code = r#"
def delete_user_account(request, user_id):
    if not request.user.has_perm("auth.delete_user"):
        return "permission denied"
    User.objects.filter(id=user_id).delete()
    return "account deleted"
"#;
    fs::write(&file_path, code).expect("write file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-862"),
        "did not expect CWE-862 finding when explicit permission check exists, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn fastapi_endpoint_with_depends_guard_has_no_cwe862_finding() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_cwe862_depends_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);
    let file_path = temp_dir.join("api.py");
    let code = r#"
@router.delete("/users/{user_id}", dependencies=[Depends(require_admin)])
def delete_user(user_id: int):
    db_delete_user(user_id)
"#;
    fs::write(&file_path, code).expect("write file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-862"),
        "did not expect CWE-862 finding for FastAPI route guarded by Depends, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

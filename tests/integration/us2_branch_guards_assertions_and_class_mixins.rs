//! Wave 2 Precision Tests: Syntactic branch guards, assertions, and class MRO authorization mixins.

#[path = "../common/mod.rs"]
mod common;

use common::run_scan;
use std::fs;

#[test]
fn test_assert_guard_neutralizes_taint() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_assert_guard_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let test_file = temp_dir.join("assert_safe.py");
    let code = r#"
import os

def run_pinned_script(script_name):
    # assert statement validates script_name before command execution
    assert script_name.isalnum()
    os.system(f"/usr/local/bin/{script_name}.sh")
"#;
    fs::write(&test_file, code).expect("write test file");

    let outcome = run_scan(&[&test_file]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.is_empty(),
        "assert guard should neutralize taint and emit 0 findings, got: {results:?}"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_branch_predicate_guard_neutralizes_taint() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_branch_guard_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let test_file = temp_dir.join("branch_safe.py");
    let code = r#"
import os

def delete_user_asset(filename):
    if not filename.isalnum() or ".." in filename:
        raise ValueError("Invalid filename")
    os.remove(f"/tmp/assets/{filename}")
"#;
    fs::write(&test_file, code).expect("write test file");

    let outcome = run_scan(&[&test_file]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.is_empty(),
        "branch guard with early raise should neutralize CWE-022, got: {results:?}"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_django_class_view_permission_mixin_satisfies_invariant() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_mixin_guard_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let test_file = temp_dir.join("views.py");
    let code = r#"
from django.views import View
from django.contrib.auth.mixins import PermissionRequiredMixin

class UserDeleteView(PermissionRequiredMixin, View):
    permission_required = "users.delete"

    def post(self, request, pk):
        User.objects.filter(id=pk).delete()
"#;
    fs::write(&test_file, code).expect("write test file");

    let outcome = run_scan(&[&test_file]);
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.is_empty(),
        "class inheriting PermissionRequiredMixin should satisfy CWE-862 invariant, got: {results:?}"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

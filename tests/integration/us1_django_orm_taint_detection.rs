//! Phase 6 (specs/011-framework-models-and-guard-invariants), User Story 1:
//! Detect taint originating from Django request objects flowing into raw ORM SQL sinks.
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn django_request_post_taint_flows_to_rawsql_sink() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_django_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);
    let file_path = temp_dir.join("views.py");
    let code = r#"
from django.db.models.expressions import RawSQL

def user_search_view(request):
    search_param = request.POST["search"]
    query = "SELECT * FROM users WHERE name = " + search_param
    raw_query = RawSQL(query, [])
    return raw_query
"#;
    fs::write(&file_path, code).expect("write file");

    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-089"),
        "expected CWE-089 finding for Django request parameter to RawSQL sink, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

//! Phase 10 (specs/019-production-framework-model-packs-expansion), User Story 1:
//! SQLAlchemy 2.0 ORM & Core raw query SQL injection detection (CWE-089) and sanitization.

#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn test_sqlalchemy_session_execute_text_sqli() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_sqla_session_exec_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let app_py = temp_dir.join("app.py");
    let code = r#"
from sqlalchemy import text
from flask import request

def search_user(request, session):
    username = request.args.get("username")
    query = text(f"SELECT * FROM users WHERE username = '{username}'")
    return session.execute(query)
"#;
    fs::write(&app_py, code).expect("write app.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-089"),
        "expected CWE-089 finding for raw text in session.execute, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_sqlalchemy_connection_execute_text_sqli() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_sqla_conn_exec_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let app_py = temp_dir.join("app.py");
    let code = r#"
from sqlalchemy import text
from flask import request

def direct_query(request, conn):
    table = request.args.get("table")
    raw_sql = text(f"SELECT * FROM {table}")
    return conn.execute(raw_sql)
"#;
    fs::write(&app_py, code).expect("write app.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-089"),
        "expected CWE-089 finding for conn.execute with text(), got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_sqlalchemy_select_where_text_sqli() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_sqla_select_where_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let app_py = temp_dir.join("app.py");
    let code = r#"
from sqlalchemy import select, text
from flask import request

def filter_users(request, session, User):
    filter_val = request.args.get("filter")
    stmt = select(User).where(text(f"status = '{filter_val}'"))
    return session.execute(stmt)
"#;
    fs::write(&app_py, code).expect("write app.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-089"),
        "expected CWE-089 finding for select().where(text(...)), got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_sqlalchemy_parameterized_bindparam_safe() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_sqla_bindparam_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let app_py = temp_dir.join("app.py");
    let code = r#"
from sqlalchemy import text, bindparam
from flask import request

def safe_search(request, session):
    raw_user = request.args.get("username")
    safe_param = bindparam("u", value=raw_user)
    stmt = text("SELECT * FROM users WHERE username = :u")
    return session.execute(stmt, {"u": safe_param})
"#;
    fs::write(&app_py, code).expect("write app.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-089"),
        "expected no CWE-089 finding for parameterized bindparam query, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

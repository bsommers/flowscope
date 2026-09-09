//! Phase 10 (specs/019-production-framework-model-packs-expansion), User Story 3:
//! Unsafe deserialization expansion (CWE-502) across PyYAML, pickle, shelve, marshal, jsonpickle, and safe_load.

#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn test_yaml_unsafe_load_cwe502() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_yaml_unsafe_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let app_py = temp_dir.join("app.py");
    let code = r#"
import yaml
from flask import request

def parse_config():
    payload = request.data
    return yaml.unsafe_load(payload)
"#;
    fs::write(&app_py, code).expect("write app.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-502"),
        "expected CWE-502 finding for yaml.unsafe_load, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_yaml_load_cwe502() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_yaml_load_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let app_py = temp_dir.join("app.py");
    let code = r#"
import yaml
from flask import request

def parse_yaml_document():
    raw_text = request.data
    return yaml.load(raw_text)
"#;
    fs::write(&app_py, code).expect("write app.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-502"),
        "expected CWE-502 finding for yaml.load, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_pickle_loads_cwe502() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_pickle_loads_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let app_py = temp_dir.join("app.py");
    let code = r#"
import pickle
from flask import request

def restore_session():
    data = request.data
    return pickle.loads(data)
"#;
    fs::write(&app_py, code).expect("write app.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-502"),
        "expected CWE-502 finding for pickle.loads, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_shelve_open_cwe502() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_shelve_open_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let app_py = temp_dir.join("app.py");
    let code = r#"
import shelve
from flask import request

def open_user_shelf():
    db_name = request.args.get("db")
    return shelve.open(db_name)
"#;
    fs::write(&app_py, code).expect("write app.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-502"),
        "expected CWE-502 finding for shelve.open, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_marshal_loads_cwe502() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_marshal_loads_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let app_py = temp_dir.join("app.py");
    let code = r#"
import marshal
from flask import request

def unpack_code_object():
    blob = request.data
    return marshal.loads(blob)
"#;
    fs::write(&app_py, code).expect("write app.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-502"),
        "expected CWE-502 finding for marshal.loads, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_jsonpickle_decode_cwe502() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_jsonpickle_decode_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let app_py = temp_dir.join("app.py");
    let code = r#"
import jsonpickle
from flask import request

def parse_json_object():
    body = request.data
    return jsonpickle.decode(body)
"#;
    fs::write(&app_py, code).expect("write app.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-502"),
        "expected CWE-502 finding for jsonpickle.decode, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_yaml_safe_load_suppresses_cwe502() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_yaml_safe_load_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let app_py = temp_dir.join("app.py");
    let code = r#"
import yaml
from flask import request

def parse_safe_document():
    raw_text = request.data
    return yaml.safe_load(raw_text)
"#;
    fs::write(&app_py, code).expect("write app.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-502"),
        "expected no CWE-502 finding when using yaml.safe_load, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

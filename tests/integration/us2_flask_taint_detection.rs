//! Phase 10 (specs/019-production-framework-model-packs-expansion), User Story 2:
//! Flask web ecosystem taint detection across SSTI (CWE-094), Open Redirect (CWE-601),
//! Path Traversal (CWE-022), and sanitizers (werkzeug.utils.secure_filename, markupsafe.escape, url_for).

#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn test_flask_render_template_string_ssti() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_flask_ssti_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let app_py = temp_dir.join("app.py");
    let code = r#"
from flask import Flask, request, render_template_string

app = Flask(__name__)

@app.route("/hello")
def hello():
    name = request.args.get("name")
    template = f"Hello {name}!"
    return render_template_string(template)
"#;
    fs::write(&app_py, code).expect("write app.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-094"),
        "expected CWE-094 finding for render_template_string SSTI, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_flask_open_redirect() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_flask_open_redirect_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let app_py = temp_dir.join("app.py");
    let code = r#"
from flask import Flask, request, redirect

app = Flask(__name__)

@app.route("/login")
def login():
    target = request.args.get("next")
    return redirect(target)
"#;
    fs::write(&app_py, code).expect("write app.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-601"),
        "expected CWE-601 finding for untrusted redirect target, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_flask_send_file_path_traversal() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_flask_send_file_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let app_py = temp_dir.join("app.py");
    let code = r#"
from flask import Flask, request, send_file

app = Flask(__name__)

@app.route("/download")
def download():
    filename = request.form.get("filename")
    return send_file(filename)
"#;
    fs::write(&app_py, code).expect("write app.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-022"),
        "expected CWE-022 finding for send_file path traversal, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_flask_secure_filename_sanitizer() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_flask_secure_fn_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let app_py = temp_dir.join("app.py");
    let code = r#"
from flask import Flask, request, send_file
from werkzeug.utils import secure_filename

app = Flask(__name__)

@app.route("/upload")
def upload():
    uploaded_name = request.form.get("filename")
    safe_name = secure_filename(uploaded_name)
    return send_file(safe_name)
"#;
    fs::write(&app_py, code).expect("write app.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-022"),
        "expected no CWE-022 finding when sanitized with secure_filename, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_flask_url_for_redirect_sanitizer() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_flask_url_for_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let app_py = temp_dir.join("app.py");
    let code = r#"
from flask import Flask, request, redirect, url_for

app = Flask(__name__)

@app.route("/goto_profile")
def goto_profile():
    user = request.args.get("user")
    safe_target = url_for("profile", username=user)
    return redirect(safe_target)
"#;
    fs::write(&app_py, code).expect("write app.py");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-601"),
        "expected no CWE-601 finding when sanitized with url_for, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

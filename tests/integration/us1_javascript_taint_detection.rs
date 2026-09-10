//! Phase 11 (specs/020-multilanguage-frontend-javascript-typescript), User Story 1:
//! JavaScript vulnerability detection & taint propagation across Express.js routes.

#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn test_express_sqli_template_literal() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_js_express_sqli_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let app_js = temp_dir.join("app.js");
    let code = r#"
const express = require('express');
const db = require('./db');
const app = express();

app.get('/users', (req, res) => {
    const user = req.query.username;
    const query = `SELECT * FROM users WHERE username = '${user}'`;
    db.query(query);
});
"#;
    fs::write(&app_js, code).expect("write app.js");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-089"),
        "expected CWE-089 finding for Express SQL injection in db.query, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_express_command_injection() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_js_express_cmdi_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let app_js = temp_dir.join("server.js");
    let code = r#"
const express = require('express');
const { exec } = require('child_process');
const app = express();

app.post('/ping', (req, res) => {
    const host = req.body.host;
    const cmd = "ping -c 1 " + host;
    exec(cmd);
});
"#;
    fs::write(&app_js, code).expect("write server.js");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected CWE-078 finding for Express command injection in exec, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_express_path_traversal() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_js_express_path_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let app_js = temp_dir.join("app.js");
    let code = r#"
const express = require('express');
const fs = require('fs');
const app = express();

app.get('/download', (req, res) => {
    const file = req.query.filename;
    fs.readFile(file, (err, data) => {
        res.send(data);
    });
});
"#;
    fs::write(&app_js, code).expect("write app.js");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-022"),
        "expected CWE-022 finding for fs.readFile path traversal, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_express_xss() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_js_express_xss_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let app_js = temp_dir.join("app.js");
    let code = r#"
const express = require('express');
const app = express();

app.get('/greet', (req, res) => {
    const name = req.query.name;
    res.send(`<h1>Welcome, ${name}!</h1>`);
});
"#;
    fs::write(&app_js, code).expect("write app.js");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-079"),
        "expected CWE-079 finding for unescaped res.send XSS, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_express_sanitized_path_basename_safe() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_js_express_safe_path_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let app_js = temp_dir.join("app.js");
    let code = r#"
const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();

app.get('/safe-download', (req, res) => {
    const rawFile = req.query.filename;
    const safeFile = path.basename(rawFile);
    fs.readFile(safeFile, (err, data) => {
        res.send(data);
    });
});
"#;
    fs::write(&app_js, code).expect("write app.js");

    let outcome = run_scan(&[&temp_dir]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-022"),
        "expected no CWE-022 finding when sanitized with path.basename, got: {:?}",
        outcome.sarif
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

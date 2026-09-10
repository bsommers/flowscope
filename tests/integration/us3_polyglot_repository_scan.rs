//! Phase 11 (specs/020-multilanguage-frontend-javascript-typescript), User Story 3:
//! Polyglot multi-language repository scan (Python backend + TypeScript API gateway).

#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn test_polyglot_python_and_typescript_scan() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_polyglot_repo_{}",
        std::process::id()
    ));
    let backend_dir = temp_dir.join("services").join("auth");
    let gateway_dir = temp_dir.join("gateway");
    let _ = fs::create_dir_all(&backend_dir);
    let _ = fs::create_dir_all(&gateway_dir);

    // 1. Python backend microservice with Command Injection (CWE-078)
    let auth_py = backend_dir.join("auth.py");
    let py_code = r#"
import os
from flask import request

def trigger_backup(request):
    backup_file = request.args.get("file")
    os.system(f"tar -czf backup.tar.gz {backup_file}")
"#;
    fs::write(&auth_py, py_code).expect("write auth.py");

    // 2. TypeScript gateway microservice with SQL Injection (CWE-089)
    let gateway_ts = gateway_dir.join("server.ts");
    let ts_code = r#"
import express, { Request, Response } from 'express';
import { db } from './database';

const app = express();

app.get('/api/users', (req: Request, res: Response) => {
    const role = req.query.role as string;
    const query = `SELECT * FROM accounts WHERE role = '${role}'`;
    db.query(query);
});
"#;
    fs::write(&gateway_ts, ts_code).expect("write server.ts");

    let outcome = run_scan(&[&temp_dir]);

    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "expected CWE-078 finding in Python service, got: {:?}",
        outcome.sarif
    );
    assert!(
        contains_rule(&outcome.sarif, "CWE-089"),
        "expected CWE-089 finding in TypeScript gateway, got: {:?}",
        outcome.sarif
    );

    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    let cwe_078_finding = results
        .iter()
        .find(|r| r["ruleId"] == "CWE-078")
        .expect("finding for CWE-078");
    let cwe_089_finding = results
        .iter()
        .find(|r| r["ruleId"] == "CWE-089")
        .expect("finding for CWE-089");

    let uri_078 = cwe_078_finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        .as_str()
        .unwrap();
    let uri_089 = cwe_089_finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        .as_str()
        .unwrap();

    assert!(
        uri_078.ends_with("auth.py"),
        "expected auth.py URI, got: {uri_078}"
    );
    assert!(
        uri_089.ends_with("server.ts"),
        "expected server.ts URI, got: {uri_089}"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

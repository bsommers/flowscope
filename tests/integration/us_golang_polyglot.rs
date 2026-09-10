//! Phase 11 (specs/022-multilanguage-backend-golang), User Story 4:
//! Polyglot multi-language repository scan (Python backend + TypeScript API gateway + Go microservice).

#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};
use std::fs;

#[test]
fn test_polyglot_python_typescript_and_go_scan() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_polyglot_trio_{}",
        std::process::id()
    ));
    let auth_dir = temp_dir.join("services").join("auth");
    let gateway_dir = temp_dir.join("gateway");
    let payments_dir = temp_dir.join("services").join("payments");

    let _ = fs::create_dir_all(&auth_dir);
    let _ = fs::create_dir_all(&gateway_dir);
    let _ = fs::create_dir_all(&payments_dir);

    // 1. Python auth service with Command Injection (CWE-078)
    let auth_py = auth_dir.join("auth.py");
    let py_code = r#"
import os
from flask import request

def trigger_backup(request):
    backup_file = request.args.get("file")
    os.system(f"tar -czf backup.tar.gz {backup_file}")
"#;
    fs::write(&auth_py, py_code).expect("write auth.py");

    // 2. TypeScript gateway service with SQL Injection (CWE-089)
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

    // 3. Go payments microservice with Path Traversal (CWE-022) & Open Redirect (CWE-601)
    let pay_go = payments_dir.join("payment.go");
    let go_code = r#"
package payments

import (
    "net/http"
    "os"
    "github.com/gin-gonic/gin"
)

func DownloadReceipt(w http.ResponseWriter, r *http.Request) {
    receiptPath := r.FormValue("receipt")
    data, _ := os.ReadFile(receiptPath)
    w.Write(data)
}

func PaymentCallback(c *gin.Context) {
    redirectUrl := c.Query("return_to")
    c.Redirect(302, redirectUrl)
}
"#;
    fs::write(&pay_go, go_code).expect("write payment.go");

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
    assert!(
        contains_rule(&outcome.sarif, "CWE-022"),
        "expected CWE-022 finding in Go payment service, got: {:?}",
        outcome.sarif
    );
    assert!(
        contains_rule(&outcome.sarif, "CWE-601"),
        "expected CWE-601 finding in Go payment service, got: {:?}",
        outcome.sarif
    );
}

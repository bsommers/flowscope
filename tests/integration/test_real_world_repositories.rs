//! Real-World Functional Test Suite
//! Tests real-world repositories, complex polyglot architectures, and production application layouts beyond synth fixtures.

#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_raw, run_scan};
use std::fs;
use std::path::Path;

#[test]
fn test_real_world_local_workspace_scans() {
    // Scan real repositories on developer machine if present
    let home = std::env::var("HOME").unwrap_or_default();
    let repo1 = format!("{home}/src/hivemq-metrics-extension");
    let repo2 = format!("{home}/src/floppy-music");
    let repo3 = format!("{home}/src/voicebox");
    let real_repos = [&repo1, &repo2, &repo3];

    let temp_out = std::env::temp_dir().join(format!(
        "flowscope_real_world_dashboard_{}.html",
        std::process::id()
    ));

    for repo in &real_repos {
        let path = Path::new(repo.as_str());
        if path.exists() {
            // 1. Test SARIF scan
            let outcome = run_scan(&[path]);
            assert_eq!(outcome.exit_code, 0, "Scan of {repo} failed with code {}", outcome.exit_code);
            assert!(
                outcome.sarif["runs"][0]["results"].is_array(),
                "SARIF results should be an array for {repo}"
            );

            // 2. Test HTML dashboard generation from arbitrary working directory
            let raw_html_outcome = run_raw(&[
                "scan",
                repo,
                "--format",
                "html",
                "--output",
                temp_out.to_str().unwrap(),
            ]);
            assert_eq!(
                raw_html_outcome.exit_code, 0,
                "HTML scan of {repo} failed: {}",
                raw_html_outcome.stderr
            );
            assert!(
                temp_out.exists(),
                "Expected HTML dashboard output file at {:?}",
                temp_out
            );
            let html_content = fs::read_to_string(&temp_out).expect("read html output");
            assert!(
                html_content.contains("<!DOCTYPE html>"),
                "HTML dashboard should contain valid HTML5 doctype for {repo}"
            );
            let _ = fs::remove_file(&temp_out);
        }
    }
}

#[test]
fn test_real_world_remote_git_repo_scan_gods_eye_view() {
    let repo_url = "https://github.com/bilawalsidhu/gods-eye-view";
    let temp_out = std::env::temp_dir().join(format!(
        "flowscope_gods_eye_view_dashboard_{}.html",
        std::process::id()
    ));

    let raw_html_outcome = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        repo_url,
        "--format",
        "html",
        "--output",
        temp_out.to_str().unwrap(),
    ]);

    assert_eq!(
        raw_html_outcome.exit_code, 0,
        "Remote git scan of {} failed: {}",
        repo_url, raw_html_outcome.stderr
    );
    assert!(
        temp_out.exists(),
        "Expected HTML dashboard output file at {:?}",
        temp_out
    );
    let html_content = fs::read_to_string(&temp_out).expect("read html output");
    assert!(
        html_content.contains("<!DOCTYPE html>"),
        "HTML dashboard should contain valid HTML5 doctype for {}",
        repo_url
    );
    assert!(
        html_content.contains("gods-eye-view"),
        "HTML dashboard should reference repository target"
    );

    let _ = fs::remove_file(&temp_out);
}

#[test]
fn test_real_world_polyglot_e_commerce_microservices() {
    // Realistic multi-tier e-commerce codebase with services/, gateway/, and workers/
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_realworld_ecommerce_{}",
        std::process::id()
    ));
    let gateway_dir = temp_dir.join("gateway").join("src").join("routes");
    let orders_service_dir = temp_dir.join("services").join("orders");
    let inventory_service_dir = temp_dir.join("services").join("inventory");
    let worker_dir = temp_dir.join("workers").join("pdf_generator");

    fs::create_dir_all(&gateway_dir).expect("create gateway dir");
    fs::create_dir_all(&orders_service_dir).expect("create orders dir");
    fs::create_dir_all(&inventory_service_dir).expect("create inventory dir");
    fs::create_dir_all(&worker_dir).expect("create worker dir");

    // 1. TypeScript Gateway (Express) with route parameter vulnerability and sanitized route
    let gateway_file = gateway_dir.join("proxy.ts");
    let gateway_code = r#"
import express, { Request, Response } from 'express';
import { db } from '../db';
import path from 'path';

const app = express();

// Vulnerable: SQL Injection (CWE-089) via raw query interpolation
app.get('/orders/:id', (req: Request, res: Response) => {
    const orderId = req.params.id;
    const sql = `SELECT * FROM orders WHERE id = '${orderId}'`;
    db.query(sql);
    res.json({ status: 'ok' });
});

// Safe: Path Traversal sanitized via path.basename
app.get('/invoices/download', (req: Request, res: Response) => {
    const rawFilename = req.query.file as string;
    const safeFilename = path.basename(rawFilename);
    res.download(`/var/invoices/${safeFilename}`);
});
"#;
    fs::write(&gateway_file, gateway_code).expect("write gateway code");

    // 2. Python Orders Service (FastAPI) with command injection and allowlist-sanitized endpoint
    let orders_file = orders_service_dir.join("main.py");
    let orders_code = r#"
import os
import subprocess
from fastapi import FastAPI, HTTPException

app = FastAPI(title="Orders Service")

ALLOWED_EXPORTERS = {"csv", "json", "xml"}

# Vulnerable: Command Injection (CWE-078)
@app.post("/export/raw")
def export_raw_data(format_type: str, filter_query: str):
    cmd = f"python3 -m exporter --format {format_type} --filter {filter_query}"
    os.system(cmd)
    return {"message": "export started"}

# Safe: Sanitized via allowlist guard
@app.post("/export/safe")
def export_safe_data(format_type: str):
    if format_type not in ALLOWED_EXPORTERS:
        raise HTTPException(status_code=400, detail="Invalid format")
    subprocess.run(["python3", "-m", "exporter", "--format", format_type])
    return {"message": "safe export started"}
"#;
    fs::write(&orders_file, orders_code).expect("write orders code");

    // 3. Go Inventory Service (Gin) with Path Traversal (CWE-022) & Open Redirect (CWE-601)
    let inventory_file = inventory_service_dir.join("handler.go");
    let inventory_code = r#"
package inventory

import (
    "net/http"
    "os"
    "path/filepath"
    "github.com/gin-gonic/gin"
)

// Vulnerable: Path Traversal (CWE-022)
func GetAsset(c *gin.Context) {
    assetPath := c.Query("path")
    data, err := os.ReadFile(assetPath)
    if err != nil {
        c.String(http.StatusNotFound, "not found")
        return
    }
    c.Data(http.StatusOK, "application/octet-stream", data)
}

// Vulnerable: Open Redirect (CWE-601)
func RedirectToPartner(c *gin.Context) {
    targetURL := c.Query("redirect_uri")
    c.Redirect(http.StatusFound, targetURL)
}

// Safe: Path Traversal sanitized via filepath.Base
func GetSafeAsset(c *gin.Context) {
    rawPath := c.Query("file")
    safeName := filepath.Base(rawPath)
    data, _ := os.ReadFile(filepath.Join("/var/assets", safeName))
    c.Data(http.StatusOK, "application/octet-stream", data)
}
"#;
    fs::write(&inventory_file, inventory_code).expect("write inventory code");

    // 4. Run scan across entire multi-service repository
    let outcome = run_scan(&[&temp_dir]);
    assert_eq!(outcome.exit_code, 0);

    // Verify expected vulnerabilities detected
    assert!(
        contains_rule(&outcome.sarif, "CWE-089"),
        "Expected CWE-089 SQL Injection in TypeScript gateway"
    );
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "Expected CWE-078 Command Injection in Python orders service"
    );
    assert!(
        contains_rule(&outcome.sarif, "CWE-022"),
        "Expected CWE-022 Path Traversal in Go inventory service"
    );
    assert!(
        contains_rule(&outcome.sarif, "CWE-601"),
        "Expected CWE-601 Open Redirect in Go inventory service"
    );

    // Verify 100% SARIF CodeFlows fidelity
    let results = outcome.sarif["runs"][0]["results"].as_array().unwrap();
    for finding in results {
        let code_flows = finding["codeFlows"].as_array().expect("codeFlows array");
        assert!(!code_flows.is_empty(), "Finding must include codeFlows trace");
        let thread_flows = code_flows[0]["threadFlows"].as_array().unwrap();
        let steps = thread_flows[0]["locations"].as_array().unwrap();
        assert!(steps.len() >= 2, "CodeFlow must trace source to sink");
        assert!(
            steps[0]["location"]["message"]["text"].as_str().unwrap().starts_with("source:"),
            "First step must be source"
        );
        assert!(
            steps.last().unwrap()["location"]["message"]["text"].as_str().unwrap().starts_with("sink:"),
            "Last step must be sink"
        );
    }

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_real_world_multi_format_pipeline() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_realworld_pipeline_{}",
        std::process::id()
    ));
    fs::create_dir_all(&temp_dir).expect("create pipeline dir");

    let app_file = temp_dir.join("controller.py");
    let app_code = r#"
import os
from flask import Flask, request

app = Flask(__name__)

@app.route("/run")
def run_command():
    user_cmd = request.args.get("cmd")
    os.system(user_cmd)
    return "executed"
"#;
    fs::write(&app_file, app_code).expect("write controller code");

    let sarif_out = temp_dir.join("report.sarif.json");
    let html_out = temp_dir.join("report.html");
    let md_out = temp_dir.join("report.md");
    let pdf_out = temp_dir.join("report.pdf");

    // 1. SARIF generation
    let sarif_run = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        temp_dir.to_str().unwrap(),
        "--format",
        "sarif",
        "--output",
        sarif_out.to_str().unwrap(),
    ]);
    assert_eq!(sarif_run.exit_code, 0);
    assert!(sarif_out.exists());

    // 2. HTML generation
    let html_run = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        temp_dir.to_str().unwrap(),
        "--format",
        "html",
        "--output",
        html_out.to_str().unwrap(),
    ]);
    assert_eq!(html_run.exit_code, 0);
    assert!(html_out.exists());

    // 3. Markdown generation
    let md_run = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        temp_dir.to_str().unwrap(),
        "--format",
        "markdown",
        "--output",
        md_out.to_str().unwrap(),
    ]);
    assert_eq!(md_run.exit_code, 0);
    assert!(md_out.exists());
    let md_text = fs::read_to_string(&md_out).unwrap();
    assert!(md_text.contains("CWE-078") || md_text.contains("Finding"));

    // 4. PDF generation
    let pdf_run = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        temp_dir.to_str().unwrap(),
        "--format",
        "pdf",
        "--output",
        pdf_out.to_str().unwrap(),
    ]);
    assert_eq!(pdf_run.exit_code, 0);
    assert!(pdf_out.exists());

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_real_world_ci_cd_fail_on_findings_and_comment_suppressions() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_realworld_cicd_{}",
        std::process::id()
    ));
    let src_dir = temp_dir.join("src");
    fs::create_dir_all(&src_dir).expect("create src dir");

    let py_file = src_dir.join("handler.py");
    let py_code_vuln = r#"
import os

def process_file(user_path):
    os.system(f"cat {user_path}")
"#;
    fs::write(&py_file, py_code_vuln).expect("write handler.py");

    // 1. Without suppression: --fail-on-findings returns exit code 1
    let fail_outcome = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        src_dir.to_str().unwrap(),
        "--fail-on-findings",
    ]);
    assert_eq!(fail_outcome.exit_code, 1, "Expected exit code 1 on findings with --fail-on-findings");

    // 2. With inline comment suppression: # flowscope: ignore
    let py_code_suppressed = r#"
import os

def process_file(user_path):
    # flowscope: ignore[CWE-078]
    os.system(f"cat {user_path}")
"#;
    fs::write(&py_file, py_code_suppressed).expect("write suppressed handler.py");

    let pass_outcome = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        src_dir.to_str().unwrap(),
        "--fail-on-findings",
    ]);
    assert_eq!(pass_outcome.exit_code, 0, "Expected exit code 0 when all findings are suppressed");

    let _ = fs::remove_dir_all(&temp_dir);
}


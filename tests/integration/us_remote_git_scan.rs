//! Phase 18 (specs/018-remote-git-url-ingestion-and-sandboxed-scanning):
//! Remote Git URL ingestion, ephemeral sandboxed shallow cloning, SARIF version control provenance,
//! and RAII cleanup tests.

#[path = "../common/mod.rs"]
mod common;

use common::run_raw;
use std::fs;
use std::process::Command;

fn init_git_repo(path: &std::path::Path) {
    let _ = fs::create_dir_all(path);
    let mut init_cmd = Command::new("git");
    init_cmd.current_dir(path).arg("init").arg("-b").arg("main");
    let res = init_cmd.output().expect("git init");
    assert!(res.status.success(), "git init failed: {:?}", res);

    let _ = Command::new("git")
        .current_dir(path)
        .args(["config", "user.name", "Flowscope Tester"])
        .output();
    let _ = Command::new("git")
        .current_dir(path)
        .args(["config", "user.email", "test@flowscope.dev"])
        .output();
}

#[test]
fn test_remote_git_scan_sarif_provenance() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_git_sarif_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    init_git_repo(&temp_dir);

    let vuln_file = temp_dir.join("vuln.py");
    let vuln_code = r#"import os

def run_cmd(user_cmd):
    os.system(user_cmd)
"#;
    fs::write(&vuln_file, vuln_code).expect("write vuln file");

    let _ = Command::new("git")
        .current_dir(&temp_dir)
        .args(["add", "."])
        .output();
    let commit_res = Command::new("git")
        .current_dir(&temp_dir)
        .args(["commit", "-m", "initial commit"])
        .output()
        .expect("git commit");
    assert!(commit_res.status.success());

    let git_url = format!("file://{}", temp_dir.display());

    let outcome = run_raw(&["scan", "--source-mode", "all-params", &git_url, "--format", "sarif"]);
    assert_eq!(
        outcome.exit_code, 0,
        "scan should exit 0: {}",
        outcome.stderr
    );

    let sarif: serde_json::Value = serde_json::from_str(&outcome.stdout).expect("valid SARIF json");
    let run = &sarif["runs"][0];

    // Verify versionControlProvenance
    let vcp = run["versionControlProvenance"]
        .as_array()
        .expect("versionControlProvenance array");
    assert_eq!(vcp.len(), 1, "must emit 1 versionControlProvenance entry");
    assert_eq!(vcp[0]["repositoryUri"].as_str(), Some(git_url.as_str()));
    let rev_id = vcp[0]["revisionId"].as_str().expect("revisionId SHA");
    assert_eq!(
        rev_id.len(),
        40,
        "revisionId must be 40-char SHA: {}",
        rev_id
    );

    // Verify results and relative file path normalization
    let results = run["results"].as_array().expect("results array");
    assert_eq!(results.len(), 1, "must detect CWE-078 finding");
    assert_eq!(results[0]["ruleId"], "CWE-078");

    let uri = results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        .as_str()
        .unwrap();
    assert_eq!(
        uri, "vuln.py",
        "Finding URI must be normalized relative to repo root, got: {}",
        uri
    );

    // Verify step locations are also normalized
    let step_uri = results[0]["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"]
        ["physicalLocation"]["artifactLocation"]["uri"]
        .as_str()
        .unwrap();
    assert_eq!(
        step_uri, "vuln.py",
        "Step URI must be normalized relative to repo root, got: {}",
        step_uri
    );

    // Cleanup fixture
    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_remote_git_scan_with_ref_and_subpath() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_git_subpath_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    init_git_repo(&temp_dir);

    // Initial commit on main
    fs::write(temp_dir.join("README.md"), "# Test Repo\n").unwrap();
    let _ = Command::new("git")
        .current_dir(&temp_dir)
        .args(["add", "."])
        .output();
    let _ = Command::new("git")
        .current_dir(&temp_dir)
        .args(["commit", "-m", "init"])
        .output();

    // Create and checkout branch release/v2
    let _ = Command::new("git")
        .current_dir(&temp_dir)
        .args(["checkout", "-b", "release/v2"])
        .output();

    let sub_dir = temp_dir.join("services").join("database");
    let _ = fs::create_dir_all(&sub_dir);
    let db_file = sub_dir.join("query.py");
    let db_code = r#"import sqlite3

def get_record(cursor, user_input):
    q = "SELECT * FROM items WHERE name = '" + user_input + "'"
    cursor.execute(q)
"#;
    fs::write(&db_file, db_code).unwrap();

    let _ = Command::new("git")
        .current_dir(&temp_dir)
        .args(["add", "."])
        .output();
    let _ = Command::new("git")
        .current_dir(&temp_dir)
        .args(["commit", "-m", "add db service"])
        .output();

    let git_url = format!("file://{}", temp_dir.display());

    let outcome = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        &git_url,
        "--ref",
        "release/v2",
        "--subpath",
        "services/database",
        "--format",
        "sarif",
    ]);
    assert_eq!(
        outcome.exit_code, 0,
        "scan with ref and subpath should succeed: {}",
        outcome.stderr
    );

    let sarif: serde_json::Value = serde_json::from_str(&outcome.stdout).expect("valid SARIF json");
    let run = &sarif["runs"][0];

    let vcp = &run["versionControlProvenance"][0];
    assert_eq!(vcp["repositoryUri"].as_str(), Some(git_url.as_str()));
    assert_eq!(vcp["branch"].as_str(), Some("release/v2"));

    let results = run["results"].as_array().expect("results array");
    assert_eq!(results.len(), 1, "must find CWE-089 SQL injection");
    assert_eq!(results[0]["ruleId"], "CWE-089");

    let uri = results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        .as_str()
        .unwrap();
    assert_eq!(uri, "query.py");

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_remote_git_scan_html_dashboard_metadata() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_git_html_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    init_git_repo(&temp_dir);

    let file = temp_dir.join("entry.py");
    let code = r#"import os
def handle(param):
    os.system(param)
"#;
    fs::write(&file, code).unwrap();

    let _ = Command::new("git")
        .current_dir(&temp_dir)
        .args(["add", "."])
        .output();
    let _ = Command::new("git")
        .current_dir(&temp_dir)
        .args(["commit", "-m", "feat: entry"])
        .output();

    let git_url = format!("file://{}", temp_dir.display());

    let outcome = run_raw(&["scan", "--source-mode", "all-params", &git_url, "--format", "html"]);
    assert_eq!(
        outcome.exit_code, 0,
        "html scan should succeed: {}",
        outcome.stderr
    );

    let html = outcome.stdout;
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("flowscope"));
    assert!(html.contains("Target: <code>file://"));
    assert!(html.contains("CWE-078"));
    assert!(html.contains("OS Command Injection"));
    assert!(html.contains("entry.py"));

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_remote_git_scan_nonexistent_subpath_fails_gracefully() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_git_bad_subpath_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&temp_dir);
    init_git_repo(&temp_dir);

    fs::write(temp_dir.join("main.py"), "print('hello')\n").unwrap();
    let _ = Command::new("git")
        .current_dir(&temp_dir)
        .args(["add", "."])
        .output();
    let _ = Command::new("git")
        .current_dir(&temp_dir)
        .args(["commit", "-m", "init"])
        .output();

    let git_url = format!("file://{}", temp_dir.display());

    let outcome = run_raw(&["scan", "--source-mode", "all-params", &git_url, "--subpath", "nonexistent_subfolder"]);
    assert_eq!(
        outcome.exit_code, 2,
        "invalid subpath should exit 2: stdout: {}, stderr: {}",
        outcome.stdout, outcome.stderr
    );
    assert!(
        outcome.stderr.contains("nonexistent_subfolder"),
        "error message should cite missing subpath"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

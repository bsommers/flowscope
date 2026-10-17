use std::path::PathBuf;
use clap::Parser;
use flowscope::cli::args::{Cli, Command};

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn test_cli_pr_args_parsing() {
    let args = vec![
        "flowscope",
        "pr",
        ".",
        "--dry-run",
        "--script",
        "gh_pr.sh",
        "-o",
        "pr_out",
        "--per-finding",
        "--cwe",
        "CWE-089",
    ];
    let cli = Cli::try_parse_from(args).expect("CLI should parse pr arguments");
    match cli.command {
        Command::Pr {
            target,
            output_dir,
            script,
            create_pr,
            dry_run,
            per_finding,
            cwe,
            branch_prefix,
            base_branch,
            ai,
            provider,
            model,
        } => {
            assert_eq!(target, PathBuf::from("."));
            assert_eq!(output_dir, Some(PathBuf::from("pr_out")));
            assert_eq!(script, Some(PathBuf::from("gh_pr.sh")));
            assert!(!create_pr);
            assert!(dry_run);
            assert!(per_finding);
            assert_eq!(cwe, Some("CWE-089".to_string()));
            assert_eq!(branch_prefix, "flowscope/fix-");
            assert_eq!(base_branch, None);
            assert!(!ai);
            assert_eq!(provider, None);
            assert_eq!(model, None);
        }
        _ => panic!("Expected Command::Pr"),
    }
}

#[test]
fn test_cli_pr_args_full_options() {
    let args = vec![
        "flowscope",
        "pr",
        "https://github.com/org/repo.git",
        "--output-dir",
        "artifacts",
        "--create-pr",
        "--branch-prefix",
        "security/patch-",
        "--base-branch",
        "dev",
        "--ai",
        "--provider",
        "anthropic",
        "--model",
        "claude-3-7-sonnet",
    ];
    let cli = Cli::try_parse_from(args).expect("CLI should parse pr with full options");
    match cli.command {
        Command::Pr {
            target,
            output_dir,
            script,
            create_pr,
            dry_run,
            per_finding,
            cwe,
            branch_prefix,
            base_branch,
            ai,
            provider,
            model,
        } => {
            assert_eq!(target, PathBuf::from("https://github.com/org/repo.git"));
            assert_eq!(output_dir, Some(PathBuf::from("artifacts")));
            assert_eq!(script, None);
            assert!(create_pr);
            assert!(!dry_run);
            assert!(!per_finding);
            assert_eq!(cwe, None);
            assert_eq!(branch_prefix, "security/patch-");
            assert_eq!(base_branch, Some("dev".to_string()));
            assert!(ai);
            assert_eq!(provider, Some("anthropic".to_string()));
            assert_eq!(model, Some("claude-3-7-sonnet".to_string()));
        }
        _ => panic!("Expected Command::Pr"),
    }
}

#[test]
fn test_cli_pr_args_default_parsing() {
    let args = vec!["flowscope", "pr"];
    let cli = Cli::try_parse_from(args).expect("CLI should parse pr with defaults");
    match cli.command {
        Command::Pr {
            target,
            output_dir,
            script,
            create_pr,
            dry_run,
            per_finding,
            cwe,
            branch_prefix,
            base_branch,
            ai,
            provider,
            model,
        } => {
            assert_eq!(target, PathBuf::from("."));
            assert_eq!(output_dir, None);
            assert_eq!(script, None);
            assert!(!create_pr);
            assert!(!dry_run);
            assert!(!per_finding);
            assert_eq!(cwe, None);
            assert_eq!(branch_prefix, "flowscope/fix-");
            assert_eq!(base_branch, None);
            assert!(!ai);
            assert_eq!(provider, None);
            assert_eq!(model, None);
        }
        _ => panic!("Expected Command::Pr"),
    }
}

#[test]
fn test_generate_pr_markdown_structure_and_citations() {
    use flowscope::report::pr::{generate_pr_markdown, FindingDetail};

    let detail = FindingDetail {
        cwe_id: "CWE-089".to_string(),
        cwe_name: "SQL Injection".to_string(),
        severity: "CRITICAL".to_string(),
        file_path: "app.py".to_string(),
        sink_line: 42,
        source_line: 10,
        flow_steps: vec![
            ("SOURCE".to_string(), "app.py:10".to_string(), "cmd = request.args.get('q')".to_string()),
            ("PROPAGATE".to_string(), "app.py:25".to_string(), "query = f'SELECT * FROM users WHERE name={cmd}'".to_string()),
            ("SINK".to_string(), "app.py:42".to_string(), "cursor.execute(query)".to_string()),
        ],
        remediation_diff: "--- a/app.py\n+++ b/app.py\n@@ -42,1 +42,1 @@\n-cursor.execute(query)\n+cursor.execute('SELECT * FROM users WHERE name=%s', (cmd,))".to_string(),
        language: "python".to_string(),
    };

    let md = generate_pr_markdown(&detail);
    assert!(md.contains("# 🛡️ [Security Fix] Resolve SQL Injection (CWE-089)"));
    assert!(md.contains("https://cwe.mitre.org/data/definitions/89.html"));
    assert!(md.contains("https://capec.mitre.org/data/definitions/66.html"));
    assert!(md.contains("https://attack.mitre.org/techniques/T1190/"));
    assert!(md.contains("https://github.com/nonontic/flowscope"));
    assert!(md.contains("```diff"));
    assert!(md.contains("### A. Static SAST Verification (Flowscope)"));
    assert!(md.contains("### B. Automated Unit Test Guide"));
}

#[test]
fn test_consolidated_pr_markdown() {
    use flowscope::report::pr::{generate_consolidated_pr_markdown, FindingDetail};

    let f1 = FindingDetail {
        cwe_id: "CWE-089".to_string(),
        cwe_name: "SQL Injection".to_string(),
        severity: "CRITICAL".to_string(),
        file_path: "app.py".to_string(),
        sink_line: 42,
        source_line: 10,
        flow_steps: vec![
            ("SOURCE".to_string(), "app.py:10".to_string(), "cmd = request.args.get('q')".to_string()),
            ("SINK".to_string(), "app.py:42".to_string(), "cursor.execute(query)".to_string()),
        ],
        remediation_diff: "--- a/app.py\n+++ b/app.py\n@@ -42,1 +42,1 @@\n-cursor.execute(query)\n+cursor.execute('SELECT * FROM users WHERE name=%s', (cmd,))".to_string(),
        language: "python".to_string(),
    };

    let f2 = FindingDetail {
        cwe_id: "CWE-078".to_string(),
        cwe_name: "OS Command Injection".to_string(),
        severity: "HIGH".to_string(),
        file_path: "utils.py".to_string(),
        sink_line: 88,
        source_line: 80,
        flow_steps: vec![
            ("SOURCE".to_string(), "utils.py:80".to_string(), "target = sys.argv[1]".to_string()),
            ("SINK".to_string(), "utils.py:88".to_string(), "os.system(target)".to_string()),
        ],
        remediation_diff: "--- a/utils.py\n+++ b/utils.py\n@@ -88,1 +88,1 @@\n-os.system(target)\n+subprocess.run(['ping', '-c', '1', target], check=True)".to_string(),
        language: "python".to_string(),
    };

    let md = generate_consolidated_pr_markdown(&[f1, f2]);
    assert!(md.contains("Resolve 2 Security Vulnerabilities"));
    assert!(md.contains("CWE-089"));
    assert!(md.contains("CWE-078"));
    assert!(md.contains("app.py"));
    assert!(md.contains("utils.py"));
    assert!(md.contains("https://cwe.mitre.org/data/definitions/89.html"));
    assert!(md.contains("https://cwe.mitre.org/data/definitions/78.html"));
}

#[test]
fn test_taxonomy_citations_and_languages() {
    use flowscope::report::pr::{generate_pr_markdown, FindingDetail};

    // Test CWE-094 with ATLAS
    let detail_ai = FindingDetail {
        cwe_id: "CWE-094".to_string(),
        cwe_name: "Code Injection".to_string(),
        severity: "CRITICAL".to_string(),
        file_path: "agent.js".to_string(),
        sink_line: 15,
        source_line: 2,
        flow_steps: vec![
            ("SOURCE".to_string(), "agent.js:2".to_string(), "const prompt = req.body.prompt;".to_string()),
            ("SINK".to_string(), "agent.js:15".to_string(), "eval(prompt);".to_string()),
        ],
        remediation_diff: "--- a/agent.js\n+++ b/agent.js\n@@ -15,1 +15,1 @@\n-eval(prompt);\n+safeExecute(prompt);".to_string(),
        language: "javascript".to_string(),
    };
    let md_js = generate_pr_markdown(&detail_ai);
    assert!(md_js.contains("https://cwe.mitre.org/data/definitions/94.html"));
    assert!(md_js.contains("https://capec.mitre.org/data/definitions/242.html"));
    assert!(md_js.contains("https://attack.mitre.org/techniques/T1059/"));
    assert!(md_js.contains("https://atlas.mitre.org/techniques/AML.T0051/"));
    assert!(md_js.contains("describe(")); // Jest test template

    // Test CWE-502 with Go and ATLAS
    let detail_go = FindingDetail {
        cwe_id: "CWE-502".to_string(),
        cwe_name: "Deserialization of Untrusted Data".to_string(),
        severity: "HIGH".to_string(),
        file_path: "loader.go".to_string(),
        sink_line: 30,
        source_line: 5,
        flow_steps: vec![
            ("SOURCE".to_string(), "loader.go:5".to_string(), "data := r.Body".to_string()),
            ("SINK".to_string(), "loader.go:30".to_string(), "gob.NewDecoder(data).Decode(&obj)".to_string()),
        ],
        remediation_diff: "--- a/loader.go\n+++ b/loader.go\n".to_string(),
        language: "go".to_string(),
    };
    let md_go = generate_pr_markdown(&detail_go);
    assert!(md_go.contains("https://cwe.mitre.org/data/definitions/502.html"));
    assert!(md_go.contains("https://capec.mitre.org/data/definitions/586.html"));
    assert!(md_go.contains("https://atlas.mitre.org/techniques/AML.T0010/"));
    assert!(md_go.contains("https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/"));
    assert!(md_go.contains("func Test")); // Go testing template
}

#[test]
fn test_generate_gh_script_emission() {
    use flowscope::report::pr::{generate_gh_script, PrPlan};

    let plan = PrPlan {
        branch_name: "flowscope/fix-cwe-089-sql-injection".to_string(),
        base_branch: "main".to_string(),
        pr_title: "🛡️ [Security Fix] Resolve CWE-089 SQL Injection".to_string(),
        commit_message: "fix(security): resolve CWE-089 SQL injection via Flowscope SAST".to_string(),
        pr_markdown: "# PR Body\nDetails here.".to_string(),
        patch_content: "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,1 @@\n-bad\n+good\n".to_string(),
    };

    let script = generate_gh_script(&plan);
    assert!(script.starts_with("#!/usr/bin/env bash"));
    assert!(script.contains("set -euo pipefail"));
    assert!(script.contains("BRANCH=\"flowscope/fix-cwe-089-sql-injection\""));
    assert!(script.contains("BASE_BRANCH=\"main\""));
    assert!(script.contains("PR_TITLE=\"🛡️ [Security Fix] Resolve CWE-089 SQL Injection\""));
    assert!(script.contains("COMMIT_MSG=\"fix(security): resolve CWE-089 SQL injection via Flowscope SAST\""));
    assert!(script.contains("git checkout -b \"$BRANCH\""));
    assert!(script.contains("git apply << 'EOF'"));
    assert!(script.contains("git add -u && git commit -m \"$COMMIT_MSG\""));
    assert!(script.contains("git push -u origin \"$BRANCH\""));
    assert!(script.contains("gh pr create --title \"$PR_TITLE\" --body-file \"$BODY_FILE\" --base \"$BASE_BRANCH\" --head \"$BRANCH\""));

    // Empty patch variant
    let empty_patch_plan = PrPlan {
        branch_name: "flowscope/fix-empty".to_string(),
        base_branch: "main".to_string(),
        pr_title: "Fix".to_string(),
        commit_message: "empty".to_string(),
        pr_markdown: "body".to_string(),
        patch_content: "".to_string(),
    };
    let script_empty = generate_gh_script(&empty_patch_plan);
    assert!(!script_empty.contains("git apply << 'EOF'"));
    assert!(script_empty.contains("No patch"));
}

#[test]
fn test_execute_git_dispatch_dry_or_mock() {
    let _lock = ENV_LOCK.lock().unwrap();
    use flowscope::report::pr::{execute_git_dispatch, PrPlan};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    // 1. Create bare remote repository to act as 'origin'
    let remote_dir = tempfile::tempdir().expect("tempdir for remote");
    let bare_init = Command::new("git")
        .args(["init", "--bare"])
        .current_dir(remote_dir.path())
        .output()
        .expect("git init --bare");
    assert!(bare_init.status.success());

    // 2. Create local working repository
    let repo_dir = tempfile::tempdir().expect("tempdir for repo");
    let init_res = Command::new("git")
        .args(["init", "-b", "main"])
        .current_dir(repo_dir.path())
        .output()
        .expect("git init -b main");
    if !init_res.status.success() {
        // Fallback for older git without -b
        let _ = Command::new("git")
            .args(["init"])
            .current_dir(repo_dir.path())
            .output();
        let _ = Command::new("git")
            .args(["checkout", "-b", "main"])
            .current_dir(repo_dir.path())
            .output();
    }

    let _ = Command::new("git")
        .args(["config", "user.name", "Flowscope Tester"])
        .current_dir(repo_dir.path())
        .output();
    let _ = Command::new("git")
        .args(["config", "user.email", "tester@flowscope.dev"])
        .current_dir(repo_dir.path())
        .output();
    let _ = Command::new("git")
        .args(["remote", "add", "origin", remote_dir.path().to_str().unwrap()])
        .current_dir(repo_dir.path())
        .output();

    // Create an initial tracked file and commit it
    let test_file = repo_dir.path().join("app.py");
    fs::write(&test_file, "def query():\n    bad_call()\n").expect("write app.py");

    let add_res = Command::new("git")
        .args(["add", "app.py"])
        .current_dir(repo_dir.path())
        .output()
        .expect("git add");
    assert!(add_res.status.success());

    let commit_res = Command::new("git")
        .args(["commit", "-m", "initial commit"])
        .current_dir(repo_dir.path())
        .output()
        .expect("git commit");
    assert!(commit_res.status.success());

    let push_res = Command::new("git")
        .args(["push", "-u", "origin", "main"])
        .current_dir(repo_dir.path())
        .output()
        .expect("git push initial");
    assert!(push_res.status.success());

    // 3. Create mock gh binary
    let bin_dir = tempfile::tempdir().expect("tempdir for mock bin");
    let mock_gh = bin_dir.path().join("gh");
    fs::write(
        &mock_gh,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
    echo "gh version 2.50.0 (mock)"
    exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
    echo "https://github.com/nonontic/flowscope/pull/42"
    exit 0
fi
echo "unknown mock invocation: $@" >&2
exit 1
"#,
    ).expect("write mock gh");
    let mut perms = fs::metadata(&mock_gh).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&mock_gh, perms).unwrap();

    unsafe {
        std::env::set_var("FLOWSCOPE_GH_BIN", mock_gh.to_str().unwrap());
    }

    // 4. Execute dispatch with valid patch and mock gh
    let plan = PrPlan {
        branch_name: "flowscope/fix-cwe-089-sql-injection".to_string(),
        base_branch: "main".to_string(),
        pr_title: "🛡️ [Security Fix] Resolve SQL Injection".to_string(),
        commit_message: "fix(security): resolve SQL injection".to_string(),
        pr_markdown: "## Fix Details".to_string(),
        patch_content: "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def query():\n-    bad_call()\n+    good_call()\n".to_string(),
    };

    let result = execute_git_dispatch(&plan, repo_dir.path());
    assert!(result.is_ok(), "execute_git_dispatch failed: {:?}", result);
    let pr_url = result.unwrap();
    assert_eq!(pr_url, "https://github.com/nonontic/flowscope/pull/42");

    // Verify file content was patched
    let patched_content = fs::read_to_string(&test_file).unwrap();
    assert!(patched_content.contains("good_call()"));

    // 5. Execute dispatch when gh is unavailable
    unsafe {
        std::env::set_var("FLOWSCOPE_GH_BIN", "/nonexistent/path/to/gh");
    }
    let plan_no_gh = PrPlan {
        branch_name: "flowscope/fix-no-gh".to_string(),
        base_branch: "main".to_string(),
        pr_title: "🛡️ [Security Fix] Without GH CLI".to_string(),
        commit_message: "fix(security): branch only".to_string(),
        pr_markdown: "## No GH".to_string(),
        patch_content: "".to_string(),
    };
    let result_no_gh = execute_git_dispatch(&plan_no_gh, repo_dir.path());
    assert!(result_no_gh.is_ok());
    let msg = result_no_gh.unwrap();
    assert!(msg.contains("Install GitHub CLI ('gh')"));

    // 6. Execute dispatch with failing patch
    let failing_plan = PrPlan {
        branch_name: "flowscope/fix-fail".to_string(),
        base_branch: "main".to_string(),
        pr_title: "Fail".to_string(),
        commit_message: "fail".to_string(),
        pr_markdown: "fail".to_string(),
        patch_content: "--- a/nonexistent.py\n+++ b/nonexistent.py\n@@ -1,1 +1,1 @@\n-bad\n+good\n".to_string(),
    };
    let result_fail = execute_git_dispatch(&failing_plan, repo_dir.path());
    assert!(result_fail.is_err());
    assert!(result_fail.unwrap_err().contains("git apply failed"));

    // Cleanup env var
    unsafe {
        std::env::remove_var("FLOWSCOPE_GH_BIN");
    }
}

#[test]
fn test_e2e_pr_command_dry_run() {
    use std::fs;
    use tempfile::tempdir;

    let dir = tempdir().unwrap();
    let src_file = dir.path().join("vuln.py");
    fs::write(
        &src_file,
        r#"import os
from flask import request

def handler():
    cmd = request.args.get("cmd")
    os.system(cmd)
"#,
    ).unwrap();

    let out_dir = dir.path().join("pr_output");

    let status = flowscope::cli::run_with_args(vec![
        "flowscope".to_string(),
        "pr".to_string(),
        dir.path().to_str().unwrap().to_string(),
        "-o".to_string(),
        out_dir.to_str().unwrap().to_string(),
        "--script".to_string(),
        out_dir.join("gh_pr.sh").to_str().unwrap().to_string(),
        "--dry-run".to_string(),
    ]);

    assert_eq!(status, 0);
    assert!(out_dir.join("PULL_REQUEST.md").exists());
    assert!(out_dir.join("remediation.patch").exists());
    assert!(out_dir.join("gh_pr.sh").exists());

    let md = fs::read_to_string(out_dir.join("PULL_REQUEST.md")).unwrap();
    assert!(md.contains("CWE-078"));
    assert!(md.contains("Command Injection"));

    let patch = fs::read_to_string(out_dir.join("remediation.patch")).unwrap();
    assert!(patch.contains("shlex"));

    let script = fs::read_to_string(out_dir.join("gh_pr.sh")).unwrap();
    assert!(script.contains("#!/usr/bin/env bash"));
    assert!(script.contains("git apply"));
}

#[test]
fn test_e2e_pr_command_script_output() {
    use std::fs;
    use tempfile::tempdir;

    let dir = tempdir().unwrap();
    let src_file = dir.path().join("vuln.py");
    fs::write(
        &src_file,
        r#"import os
from flask import request

def handler():
    cmd = request.args.get("cmd")
    os.system(cmd)
"#,
    ).unwrap();

    let script_path = dir.path().join("custom_gh_pr.sh");

    let status = flowscope::cli::run_with_args(vec![
        "flowscope".to_string(),
        "pr".to_string(),
        dir.path().to_str().unwrap().to_string(),
        "--script".to_string(),
        script_path.to_str().unwrap().to_string(),
        "--dry-run".to_string(),
    ]);

    assert_eq!(status, 0);
    assert!(script_path.exists());

    let script = fs::read_to_string(&script_path).unwrap();
    assert!(script.starts_with("#!/usr/bin/env bash"));
    assert!(script.contains("set -euo pipefail"));
    assert!(script.contains("git checkout"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::metadata(&script_path).unwrap().permissions();
        assert_ne!(perms.mode() & 0o111, 0, "script should be executable");
    }
}

#[test]
fn test_e2e_pr_command_per_finding() {
    use std::fs;
    use tempfile::tempdir;

    let dir = tempdir().unwrap();
    let src_file = dir.path().join("vuln_multi.py");
    fs::write(
        &src_file,
        r#"import os
from flask import request

def handler1():
    cmd = request.args.get("cmd")
    os.system(cmd)

def handler2():
    raw_html = request.args.get("html")
    return raw_html
"#,
    ).unwrap();

    let out_dir = dir.path().join("per_finding_output");

    let status = flowscope::cli::run_with_args(vec![
        "flowscope".to_string(),
        "pr".to_string(),
        dir.path().to_str().unwrap().to_string(),
        "-o".to_string(),
        out_dir.to_str().unwrap().to_string(),
        "--per-finding".to_string(),
        "--dry-run".to_string(),
    ]);

    assert_eq!(status, 0);
    assert!(out_dir.exists());
    assert!(out_dir.join("PULL_REQUEST_1.md").exists());
    assert!(out_dir.join("remediation_1.patch").exists());
}

#[test]
fn test_e2e_pr_command_no_vulnerabilities() {
    use std::fs;
    use tempfile::tempdir;

    let dir = tempdir().unwrap();
    let src_file = dir.path().join("safe.py");
    fs::write(
        &src_file,
        r#"def add(a, b):
    return a + b
"#,
    ).unwrap();

    let out_dir = dir.path().join("safe_output");

    let status = flowscope::cli::run_with_args(vec![
        "flowscope".to_string(),
        "pr".to_string(),
        dir.path().to_str().unwrap().to_string(),
        "-o".to_string(),
        out_dir.to_str().unwrap().to_string(),
        "--dry-run".to_string(),
    ]);

    assert_eq!(status, 0);
    // When no findings are detected, no PR artifacts should be written
    assert!(!out_dir.join("PULL_REQUEST.md").exists());
}

#[test]
fn test_e2e_pr_command_cwe_filter() {
    use std::fs;
    use tempfile::tempdir;

    let dir = tempdir().unwrap();
    let src_file = dir.path().join("vuln.py");
    fs::write(
        &src_file,
        r#"import os
from flask import request

def handler():
    cmd = request.args.get("cmd")
    os.system(cmd)
"#,
    ).unwrap();

    let out_dir = dir.path().join("filtered_output");

    // Filter by non-matching CWE
    let status_none = flowscope::cli::run_with_args(vec![
        "flowscope".to_string(),
        "pr".to_string(),
        dir.path().to_str().unwrap().to_string(),
        "-o".to_string(),
        out_dir.to_str().unwrap().to_string(),
        "--cwe".to_string(),
        "CWE-089".to_string(),
        "--dry-run".to_string(),
    ]);
    assert_eq!(status_none, 0);
    assert!(!out_dir.join("PULL_REQUEST.md").exists());

    // Filter by matching CWE
    let status_match = flowscope::cli::run_with_args(vec![
        "flowscope".to_string(),
        "pr".to_string(),
        dir.path().to_str().unwrap().to_string(),
        "-o".to_string(),
        out_dir.to_str().unwrap().to_string(),
        "--cwe".to_string(),
        "CWE-078".to_string(),
        "--dry-run".to_string(),
    ]);
    assert_eq!(status_match, 0);
    assert!(out_dir.join("PULL_REQUEST.md").exists());
}

#[test]
fn test_generate_unified_diff_unit() {
    let old_text = "def hello():\n    print('old')\n";
    let new_text = "def hello():\n    print('new')\n";
    let diff = flowscope::cli::pr::generate_unified_diff("hello.py", old_text, new_text);
    assert!(diff.contains("--- a/hello.py"));
    assert!(diff.contains("+++ b/hello.py"));
    assert!(diff.contains("-    print('old')"));
    assert!(diff.contains("+    print('new')"));
}

#[test]
fn test_e2e_pr_command_create_pr_dispatch() {
    let _lock = ENV_LOCK.lock().unwrap();
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use tempfile::tempdir;

    let repo_dir = tempdir().unwrap();
    let _ = std::process::Command::new("git")
        .args(["init", "-b", "main"])
        .current_dir(repo_dir.path())
        .output();
    let _ = std::process::Command::new("git")
        .args(["config", "user.name", "Flowscope Tester"])
        .current_dir(repo_dir.path())
        .output();
    let _ = std::process::Command::new("git")
        .args(["config", "user.email", "tester@flowscope.dev"])
        .current_dir(repo_dir.path())
        .output();

    let vuln_file = repo_dir.path().join("app.py");
    fs::write(
        &vuln_file,
        r#"import os
from flask import request

def handler():
    cmd = request.args.get("cmd")
    os.system(cmd)
"#,
    ).unwrap();

    let _ = std::process::Command::new("git")
        .args(["add", "app.py"])
        .current_dir(repo_dir.path())
        .output();
    let _ = std::process::Command::new("git")
        .args(["commit", "-m", "initial commit"])
        .current_dir(repo_dir.path())
        .output();

    // Mock gh script
    let bin_dir = tempdir().unwrap();
    let mock_gh = bin_dir.path().join("gh");
    fs::write(
        &mock_gh,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
    echo "gh version 2.50.0 (mock)"
    exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
    echo "https://github.com/nonontic/flowscope/pull/99"
    exit 0
fi
exit 0
"#,
    ).unwrap();
    #[cfg(unix)]
    {
        let mut perms = fs::metadata(&mock_gh).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&mock_gh, perms).unwrap();
    }

    unsafe {
        std::env::set_var("FLOWSCOPE_GH_BIN", mock_gh.to_str().unwrap());
    }

    // Set up mock remote origin so git push -u origin doesn't fail
    let remote_dir = tempdir().unwrap();
    let _ = std::process::Command::new("git")
        .args(["init", "--bare"])
        .current_dir(remote_dir.path())
        .output();
    let _ = std::process::Command::new("git")
        .args(["remote", "add", "origin", remote_dir.path().to_str().unwrap()])
        .current_dir(repo_dir.path())
        .output();
    let _ = std::process::Command::new("git")
        .args(["push", "-u", "origin", "main"])
        .current_dir(repo_dir.path())
        .output();

    let status = flowscope::cli::run_with_args(vec![
        "flowscope".to_string(),
        "pr".to_string(),
        repo_dir.path().to_str().unwrap().to_string(),
        "--create-pr".to_string(),
        "--base-branch".to_string(),
        "main".to_string(),
    ]);

    unsafe {
        std::env::remove_var("FLOWSCOPE_GH_BIN");
    }

    assert_eq!(status, 0);
}

#[test]
fn test_e2e_pr_command_ai_mode() {
    use std::fs;
    use tempfile::tempdir;

    let dir = tempdir().unwrap();
    let src_file = dir.path().join("vuln.py");
    fs::write(
        &src_file,
        r#"import os
from flask import request

def handler():
    cmd = request.args.get("cmd")
    os.system(cmd)
"#,
    ).unwrap();

    let out_dir = dir.path().join("ai_output");

    let status = flowscope::cli::run_with_args(vec![
        "flowscope".to_string(),
        "pr".to_string(),
        dir.path().to_str().unwrap().to_string(),
        "-o".to_string(),
        out_dir.to_str().unwrap().to_string(),
        "--ai".to_string(),
        "--provider".to_string(),
        "mock".to_string(),
        "--dry-run".to_string(),
    ]);

    assert_eq!(status, 0);
    assert!(out_dir.join("PULL_REQUEST.md").exists());
}





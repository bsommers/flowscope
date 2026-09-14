use std::path::PathBuf;
use clap::Parser;
use flowscope::cli::args::{Cli, Command};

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
    assert!(md_js.contains("https://capec.mitre.org/data/definitions/35.html"));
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


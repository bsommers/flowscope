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

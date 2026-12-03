//! Phase 9 (specs/015-developer-tooling-and-git-integration), User Story 3:
//! Automated remediation engine (`flowscope fix [paths]... [--apply] [--sarif <file>]`).

#[path = "../common/mod.rs"]
mod common;

use common::run_raw;
use std::fs;

#[test]
fn test_flowscope_fix_dry_run_and_apply() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_fix_remediate_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let vuln_file = temp_dir.join("cmd_vuln.py");
    let vuln_code = r#"import os

def execute_user_query(query):
    os.system(query)
"#;
    fs::write(&vuln_file, vuln_code).expect("write vuln file");

    // 1. Dry run fix
    let dry_run_outcome = run_raw(&["fix", "--source-mode", "all-params", vuln_file.to_str().unwrap()]);
    assert_eq!(
        dry_run_outcome.exit_code, 0,
        "dry-run fix should exit 0, got: {}",
        dry_run_outcome.exit_code
    );
    assert!(
        dry_run_outcome.stdout.contains("CWE-078"),
        "stdout should mention CWE-078: {}",
        dry_run_outcome.stdout
    );
    assert!(
        dry_run_outcome.stdout.contains("shlex.quote"),
        "stdout should propose shlex.quote: {}",
        dry_run_outcome.stdout
    );
    assert!(
        dry_run_outcome.stdout.contains("Dry run complete"),
        "stdout should indicate dry run: {}",
        dry_run_outcome.stdout
    );

    // File content should still be unmodified
    let content_before = fs::read_to_string(&vuln_file).unwrap();
    assert_eq!(content_before, vuln_code);

    // 2. Apply fix
    let apply_outcome = run_raw(&["fix", "--source-mode", "all-params", "--apply", vuln_file.to_str().unwrap()]);
    assert_eq!(
        apply_outcome.exit_code, 0,
        "apply fix should exit 0: {}",
        apply_outcome.stdout
    );
    assert!(
        apply_outcome.stdout.contains("Successfully applied patch"),
        "stdout should confirm patch applied: {}",
        apply_outcome.stdout
    );

    // File content should now contain shlex import and shlex.quote
    let content_after = fs::read_to_string(&vuln_file).unwrap();
    assert!(
        content_after.contains("import shlex"),
        "patched file should import shlex: {}",
        content_after
    );
    assert!(
        content_after.contains("shlex.quote("),
        "patched file should use shlex.quote: {}",
        content_after
    );

    // 3. Subsequent scan with --fail-on-findings should now pass with exit code 0
    let scan_after_outcome = run_raw(&["scan", "--source-mode", "all-params", "--fail-on-findings", vuln_file.to_str().unwrap()]);
    assert_eq!(
        scan_after_outcome.exit_code, 0,
        "scan after applying fix should find no vulnerabilities and exit 0: {}",
        scan_after_outcome.stdout
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_flowscope_fix_from_sarif() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_fix_sarif_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let vuln_file = temp_dir.join("xss_vuln.py");
    let vuln_code = r#"def view_profile(username):
    return f"<h1>Hello {username}</h1>"
"#;
    fs::write(&vuln_file, vuln_code).expect("write vuln file");

    let sarif_output = temp_dir.join("scan_results.sarif");

    // Scan to SARIF
    let scan_outcome = run_raw(&[
        "scan",
        "--source-mode",
        "all-params",
        vuln_file.to_str().unwrap(),
        "--output",
        sarif_output.to_str().unwrap(),
    ]);
    assert_eq!(scan_outcome.exit_code, 0);
    assert!(sarif_output.exists());

    // Fix using SARIF file with --apply
    let fix_outcome = run_raw(&["fix", "--source-mode", "all-params", "--sarif", sarif_output.to_str().unwrap(), "--apply"]);
    assert_eq!(
        fix_outcome.exit_code, 0,
        "fix from SARIF should exit 0: {}",
        fix_outcome.stdout
    );

    let content_after = fs::read_to_string(&vuln_file).unwrap();
    assert!(
        content_after.contains("import html"),
        "patched file should import html: {}",
        content_after
    );
    assert!(
        content_after.contains("html.escape"),
        "patched file should use html.escape: {}",
        content_after
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_flowscope_fix_honors_inline_ignore_suppression() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_fix_suppression_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let suppressed_file = temp_dir.join("suppressed_cmd.py");
    let code = r#"import os

def execute_suppressed(query):
    os.system(query)  # flowscope: ignore[CWE-078]
"#;
    fs::write(&suppressed_file, code).expect("write suppressed file");

    let findings = flowscope::remediation::context::scan_paths(
        std::slice::from_ref(&suppressed_file),
        std::path::Path::new("rules/python"),
        std::path::Path::new("rules/invariants"),
        Some(&temp_dir),
    )
    .expect("scan_paths should succeed");
    assert!(
        findings.is_empty(),
        "remediation::context::scan_paths must filter inline-suppressed findings, got: {findings:?}"
    );

    let fix_outcome = run_raw(&["fix", "--source-mode", "all-params", suppressed_file.to_str().unwrap()]);
    assert_eq!(fix_outcome.exit_code, 0);
    assert!(
        fix_outcome
            .stdout
            .contains("No security findings requiring remediation were detected."),
        "flowscope fix should report zero findings when suppressed, got: {}",
        fix_outcome.stdout
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_flowscope_fix_deduplicates_findings_at_same_sink_line() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_fix_dedup_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let multi_caller_file = temp_dir.join("multi_caller_cmd.py");
    let code = r#"import os

def run_sink(cmd):
    os.system(cmd)

def caller_one(user_input):
    run_sink(user_input)

def caller_two(other_input):
    step = other_input.strip()
    run_sink(step)
"#;
    fs::write(&multi_caller_file, code).expect("write multi caller file");

    let findings = flowscope::remediation::context::scan_paths(
        std::slice::from_ref(&multi_caller_file),
        std::path::Path::new("rules/python"),
        std::path::Path::new("rules/invariants"),
        Some(&temp_dir),
    )
    .expect("scan_paths should succeed");
    assert_eq!(
        findings.len(),
        1,
        "findings reaching the same physical sink line must be deduplicated, got: {findings:?}"
    );

    let fix_outcome = run_raw(&["fix", "--source-mode", "all-params", multi_caller_file.to_str().unwrap()]);
    assert_eq!(fix_outcome.exit_code, 0);
    assert!(
        fix_outcome
            .stdout
            .contains("Found 1 remediable finding(s):"),
        "flowscope fix should propose exactly 1 deduplicated remediation, got: {}",
        fix_outcome.stdout
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

/// Regression (v0.4.4): a CWE-078 patch inserts `import shlex` at the top of the file, which used
/// to shift every later patch in the same file one line too high — overwriting an unrelated line
/// and leaving the second sink vulnerable while still reporting it as applied.
#[test]
fn test_flowscope_fix_apply_two_sinks_in_one_file() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_fix_two_sinks_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let vuln_file = temp_dir.join("two_sinks.py");
    let code = r#"import os

def a(cmd):
    os.system(cmd)

def b(cmd2):
    print("about to run")
    os.system(cmd2)
"#;
    fs::write(&vuln_file, code).expect("write vuln file");

    let outcome = run_raw(&["fix", "--source-mode", "all-params", "--apply", vuln_file.to_str().unwrap()]);
    assert_eq!(
        outcome.exit_code, 0,
        "apply should exit 0: {}",
        outcome.stdout
    );
    assert!(
        outcome.stdout.contains("Applied 2 of 2"),
        "both patches should apply: {}",
        outcome.stdout
    );

    let expected = r#"import shlex
import os

def a(cmd):
    os.system(shlex.quote(cmd))

def b(cmd2):
    print("about to run")
    os.system(shlex.quote(cmd2))
"#;
    assert_eq!(fs::read_to_string(&vuln_file).unwrap(), expected);

    let _ = fs::remove_dir_all(&temp_dir);
}

/// Regression (v0.4.4): `--apply` must keep a CRLF file's line endings instead of rewriting the
/// whole file with LF.
#[test]
fn test_flowscope_fix_apply_preserves_crlf_line_endings() {
    let temp_dir =
        std::env::temp_dir().join(format!("flowscope_test_fix_crlf_{}", std::process::id()));
    let _ = fs::create_dir_all(&temp_dir);

    let vuln_file = temp_dir.join("crlf_cmd.py");
    let code = "import os\r\n\r\ndef run(cmd):\r\n    os.system(cmd)\r\n";
    fs::write(&vuln_file, code).expect("write vuln file");

    let outcome = run_raw(&["fix", "--source-mode", "all-params", "--apply", vuln_file.to_str().unwrap()]);
    assert_eq!(
        outcome.exit_code, 0,
        "apply should exit 0: {}",
        outcome.stdout
    );

    assert_eq!(
        fs::read_to_string(&vuln_file).unwrap(),
        "import shlex\r\nimport os\r\n\r\ndef run(cmd):\r\n    os.system(shlex.quote(cmd))\r\n"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

//! Phase 9 (specs/015-developer-tooling-and-git-integration), User Story 1:
//! Pre-commit & CI exit code contract (`flowscope scan --fail-on-findings` / `--strict`).

#[path = "../common/mod.rs"]
mod common;

use common::run_raw;
use std::fs;

#[test]
fn test_fail_on_findings_exits_one_on_vulnerable_code() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_fail_on_findings_vuln_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let vuln_file = temp_dir.join("vuln.py");
    let vuln_code = r#"
import os

def run_command(user_input):
    os.system(user_input)
"#;
    fs::write(&vuln_file, vuln_code).expect("write vuln file");

    // Standard scan exits 0 and emits SARIF
    let standard_outcome = run_raw(&["scan", "--source-mode", "all-params", vuln_file.to_str().unwrap()]);
    assert_eq!(
        standard_outcome.exit_code, 0,
        "standard scan should exit 0 by default, got: {}",
        standard_outcome.exit_code
    );

    // Scan with --fail-on-findings exits 1
    let strict_outcome = run_raw(&["scan", "--source-mode", "all-params", "--fail-on-findings", vuln_file.to_str().unwrap()]);
    assert_eq!(
        strict_outcome.exit_code, 1,
        "scan with --fail-on-findings should exit 1 when findings are present, got: {}",
        strict_outcome.exit_code
    );

    // Scan with --strict alias exits 1
    let strict_alias_outcome = run_raw(&["scan", "--source-mode", "all-params", "--strict", vuln_file.to_str().unwrap()]);
    assert_eq!(
        strict_alias_outcome.exit_code, 1,
        "scan with --strict alias should exit 1 when findings are present, got: {}",
        strict_alias_outcome.exit_code
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_fail_on_findings_exits_zero_on_safe_code() {
    let temp_dir = std::env::temp_dir().join(format!(
        "flowscope_test_fail_on_findings_safe_{}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&temp_dir);

    let safe_file = temp_dir.join("safe.py");
    let safe_code = r#"
import shlex
import subprocess

def run_command(safe_arg):
    escaped = shlex.quote(safe_arg)
    subprocess.run(["echo", escaped])
"#;
    fs::write(&safe_file, safe_code).expect("write safe file");

    let strict_outcome = run_raw(&["scan", "--source-mode", "all-params", "--fail-on-findings", safe_file.to_str().unwrap()]);
    assert_eq!(
        strict_outcome.exit_code, 0,
        "scan with --fail-on-findings should exit 0 on clean code, got: {}",
        strict_outcome.exit_code
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

//! CWE-078 (OS Command Injection): Acceptance Scenarios 1-3 (spec.md User Story 1), plus
//! BETTER_SCANNER.md #5.2's own worked example (a fixed argument list vs. a shell string).
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan, synth_python_dir};

fn dir() -> std::path::PathBuf {
    synth_python_dir("cwe-078-os-command-injection")
}

#[test]
fn negative_sample_not_flagged() {
    // subprocess.run(["ping", "-c", "1", host], shell=False) — a list literal never
    // propagates taint as a unit (engine::propagate's module doc).
    let outcome = run_scan(&[&dir().join("negative_1.py")]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-078"),
        "fixed-argument-list negative sample should not be flagged"
    );
}

#[test]
fn vuln_variant_1_flagged_os_system() {
    let outcome = run_scan(&[&dir().join("vuln_variant_1.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-078"));
}

#[test]
fn vuln_variant_2_flagged() {
    let outcome = run_scan(&[&dir().join("vuln_variant_2.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-078"));
}

#[test]
fn vuln_variant_3_flagged_subprocess_run_shell_true() {
    let outcome = run_scan(&[&dir().join("vuln_variant_3.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-078"));
}

#[test]
fn subprocess_popen_shell_true_flagged() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let file_path = dir.path().join("executor.py");
    let py_code = r#"
import subprocess

def execute(command):
    proc = subprocess.Popen(
        command,
        shell=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return proc.communicate()
"#;
    std::fs::write(&file_path, py_code).expect("write python file");
    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "subprocess.Popen with shell=True should be flagged as CWE-078"
    );
}

#[test]
fn subprocess_popen_list_args_shell_false_not_flagged() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let file_path = dir.path().join("safe_executor.py");
    let py_code = r#"
import subprocess

def execute_safe(target):
    proc = subprocess.Popen(
        ["ping", "-c", "1", target],
        shell=False,
        stdout=subprocess.PIPE,
    )
    return proc.communicate()
"#;
    std::fs::write(&file_path, py_code).expect("write python file");
    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-078"),
        "subprocess.Popen with list literal and shell=False should NOT be flagged as CWE-078"
    );
}

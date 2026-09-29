//! Integration test for Subprocess shell=True Keyword Injection (CWE-078).
//! Verifies that subprocess calls specifying `shell=True` are detected as sinks
//! when untrusted command strings reach them, even in deeply nested try/except blocks.

#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan};

#[test]
fn test_subprocess_popen_shell_true_in_try_block_detected() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let file_path = dir.path().join("executor.py");
    let py_code = r#"
import subprocess

class HostExecutor:
    def execute(self, command: str):
        try:
            proc = subprocess.Popen(
                command,
                shell=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            return proc.communicate()
        except Exception:
            return None
"#;
    std::fs::write(&file_path, py_code).expect("write file");
    let outcome = run_scan(&[&file_path]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-078"),
        "subprocess.Popen(command, shell=True) inside try block must be detected as CWE-078"
    );
}

#[test]
fn test_subprocess_run_shell_false_with_list_not_detected() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let file_path = dir.path().join("safe_executor.py");
    let py_code = r#"
import subprocess

def run_safe(arg):
    try:
        return subprocess.run(["ls", "-l", arg], shell=False)
    except Exception:
        return None
"#;
    std::fs::write(&file_path, py_code).expect("write file");
    let outcome = run_scan(&[&file_path]);
    assert!(
        !contains_rule(&outcome.sarif, "CWE-078"),
        "subprocess.run with list literal and shell=False must NOT be detected as CWE-078"
    );
}

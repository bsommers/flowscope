//! Shared test helpers: run the built `flowscope` binary and inspect its SARIF output.
//! Not a test binary itself — included via `#[path = "../common/mod.rs"] mod common;`. Each
//! test binary that includes it only exercises the subset of helpers relevant to that test,
//! so `#[allow(dead_code)]` here is expected, not a real-code smell.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

pub fn synth_python_dir(cwe_dir: &str) -> PathBuf {
    let synth = repo_root()
        .join("tests/fixtures/synth/corpus/python")
        .join(cwe_dir);
    if synth.exists() {
        synth
    } else {
        repo_root()
            .join("tests/fixtures/corpus/python")
            .join(cwe_dir)
    }
}

pub struct ScanOutcome {
    pub sarif: Value,
    pub stderr: String,
    pub exit_code: i32,
}

/// Runs `flowscope scan --source-mode all-params <paths>` and parses stdout as SARIF JSON.
///
/// Integration tests and the probe gate exercise bare-parameter fixtures. The product default
/// is `framework` (Phase 9); those fixtures opt into `all-params` so a source-model change does
/// not silently zero the suite. Panics if the process can't run or stdout isn't valid JSON.
pub fn run_scan(paths: &[&Path]) -> ScanOutcome {
    run_scan_with_env(paths, &[])
}

/// Product default: `--source-mode framework`. Framework request objects seed taint; a bare
/// parameter does not.
pub fn run_scan_framework(paths: &[&Path]) -> ScanOutcome {
    run_scan_with_mode(paths, &[], "framework")
}

/// Opt-in `--source-mode all-params` scan helper for legacy bare-parameter corpus and unit tests.
pub fn run_scan_all_params(paths: &[&Path]) -> ScanOutcome {
    run_scan_with_mode(paths, &[], "all-params")
}

/// Like `run_scan`, but with additional environment variables set on the child process (e.g.
/// `FLOWSCOPE_CACHE_DIR`, `FLOWSCOPE_TEST_WORK_BUDGET`). Still uses `all-params`.
pub fn run_scan_with_env(paths: &[&Path], env: &[(&str, &str)]) -> ScanOutcome {
    run_scan_with_mode(paths, env, "all-params")
}

fn run_scan_with_mode(paths: &[&Path], env: &[(&str, &str)], source_mode: &str) -> ScanOutcome {
    let exe = env!("CARGO_BIN_EXE_flowscope");
    let mut cmd = Command::new(exe);
    cmd.current_dir(repo_root())
        .arg("scan")
        .arg("--source-mode")
        .arg(source_mode)
        .args(paths);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let output = cmd.output().expect("failed to execute flowscope binary");

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let sarif: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("stdout was not valid JSON: {e}\nstdout: {stdout}\nstderr: {stderr}")
    });

    ScanOutcome {
        sarif,
        stderr,
        exit_code: output.status.code().unwrap_or(-1),
    }
}

pub fn rule_ids(sarif: &Value) -> Vec<String> {
    sarif["runs"][0]["results"]
        .as_array()
        .expect("runs[0].results should be an array")
        .iter()
        .map(|r| {
            r["ruleId"]
                .as_str()
                .expect("ruleId should be a string")
                .to_string()
        })
        .collect()
}

pub fn contains_rule(sarif: &Value, cwe_id: &str) -> bool {
    rule_ids(sarif).iter().any(|r| r == cwe_id)
}

pub struct RawOutcome {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

pub fn run_raw(args: &[&str]) -> RawOutcome {
    run_raw_with_env(args, &[])
}

pub fn run_raw_with_env(args: &[&str], env: &[(&str, &str)]) -> RawOutcome {
    let exe = env!("CARGO_BIN_EXE_flowscope");
    let mut cmd = Command::new(exe);
    cmd.current_dir(repo_root()).args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let output = cmd.output().expect("failed to execute flowscope binary");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    RawOutcome {
        stdout,
        stderr,
        exit_code: output.status.code().unwrap_or(-1),
    }
}

use std::path::Path;
use std::process::Command;

#[test]
fn test_install_script_syntax_and_help() {
    let script_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/install.sh");
    assert!(script_path.exists(), "scripts/install.sh must exist");

    // Check shell syntax
    let syntax_check = Command::new("sh")
        .arg("-n")
        .arg(&script_path)
        .output()
        .expect("failed to run sh syntax check");
    assert!(syntax_check.status.success(), "scripts/install.sh has shell syntax errors");

    // Check --help execution
    let help_output = Command::new("sh")
        .arg(&script_path)
        .arg("--help")
        .output()
        .expect("failed to run install.sh --help");
    assert!(help_output.status.success());
    let stdout = String::from_utf8_lossy(&help_output.stdout);
    assert!(stdout.contains("Flowscope Universal Installer"));
    assert!(stdout.contains("--dir"));
    assert!(stdout.contains("--version"));
}

#[test]
fn test_sync_script_syntax_and_status() {
    let script_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/sync_repo.sh");
    assert!(script_path.exists(), "scripts/sync_repo.sh must exist");

    let syntax_check = Command::new("bash")
        .arg("-n")
        .arg(&script_path)
        .output()
        .expect("failed to run bash syntax check");
    assert!(syntax_check.status.success(), "scripts/sync_repo.sh has bash syntax errors");
}

#[test]
fn test_homebrew_formula_version_alignment() {
    let formula_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("packaging/homebrew/flowscope.rb");
    assert!(formula_path.exists(), "packaging/homebrew/flowscope.rb must exist");

    let content = std::fs::read_to_string(&formula_path).expect("failed to read formula");
    assert!(content.contains("version \"0.4.0\""), "Homebrew formula must declare version 0.4.0");
    assert!(content.contains("class Flowscope < Formula"));
}

#[test]
fn test_release_workflow_matrix_coverage() {
    let workflow_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows/release.yml");
    assert!(workflow_path.exists(), ".github/workflows/release.yml must exist");

    let content = std::fs::read_to_string(&workflow_path).expect("failed to read release.yml");
    assert!(content.contains("x86_64-unknown-linux-gnu"));
    assert!(content.contains("x86_64-unknown-linux-musl"));
    assert!(content.contains("aarch64-unknown-linux-gnu"));
    assert!(content.contains("x86_64-apple-darwin"));
    assert!(content.contains("aarch64-apple-darwin"));
    assert!(content.contains("x86_64-pc-windows-msvc"));
}

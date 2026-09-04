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

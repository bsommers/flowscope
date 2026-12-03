//! Foundational: FR-007 — two runs over the same fixture produce byte-identical stdout.
#[path = "../common/mod.rs"]
mod common;

use std::process::Command;

#[test]
fn repeated_scan_is_byte_identical() {
    let file = common::synth_python_dir("cwe-078-os-command-injection").join("vuln_variant_1.py");
    let exe = env!("CARGO_BIN_EXE_flowscope");

    let run = || {
        Command::new(exe)
            .current_dir(common::repo_root())
            .arg("scan")
            .arg("--source-mode")
            .arg("all-params")
            .arg(&file)
            .output()
            .expect("failed to execute flowscope binary")
            .stdout
    };

    let first = run();
    let second = run();
    assert_eq!(
        first, second,
        "identical input must produce byte-identical output"
    );
}

//! research.md #7 / contracts/cli-interface.md: `--version` prints a single semver string.
use std::process::Command;

#[test]
fn version_flag_prints_semver() {
    let exe = env!("CARGO_BIN_EXE_flowscope");
    let output = Command::new(exe)
        .arg("--version")
        .output()
        .expect("failed to execute flowscope binary");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stdout = stdout.trim();
    assert!(
        stdout.starts_with("flowscope "),
        "unexpected --version output: {stdout:?}"
    );

    let version = stdout.trim_start_matches("flowscope ").trim();
    let parts: Vec<&str> = version.split('.').collect();
    assert_eq!(
        parts.len(),
        3,
        "expected a MAJOR.MINOR.PATCH semver string, got: {version:?}"
    );
    for part in parts {
        assert!(
            part.chars().all(|c| c.is_ascii_digit()),
            "non-numeric semver component: {part:?}"
        );
    }
}

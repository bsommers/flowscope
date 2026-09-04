//! quickstart.md's full-corpus determinism check (FR-007, SC-003): two runs over the entire
//! synth Python corpus produce byte-identical output.
use std::process::Command;

#[test]
fn full_corpus_scan_is_byte_identical_across_runs() {
    let corpus =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/synth/corpus/python");
    let exe = env!("CARGO_BIN_EXE_taintscope");

    let run = || {
        Command::new(exe)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .arg("scan")
            .arg(&corpus)
            .output()
            .expect("failed to execute taintscope binary")
            .stdout
    };

    let first = run();
    let second = run();
    assert_eq!(
        first, second,
        "identical corpus input must produce byte-identical output"
    );
    assert!(!first.is_empty());
}

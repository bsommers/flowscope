//! CWE-434 (Unrestricted Upload of File with Dangerous Type).
//!
//! Unlike the other 8 in-scope CWEs, the negative sample here is **expected to still be
//! flagged** — see `rules/python/cwe-434.yaml`'s disclosed limitation: only the `filename`
//! parameter's extension is validated; the `upload_dir` parameter reaches `open` completely
//! unchecked. This engine's sound, non-overfit model correctly (if conservatively) flags that.
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, run_scan, synth_python_dir};

fn dir() -> std::path::PathBuf {
    synth_python_dir("cwe-434-unrestricted-file-upload")
}

#[test]
fn negative_sample_is_soundly_flagged_per_disclosed_limitation() {
    let outcome = run_scan(&[&dir().join("negative_1.py")]);
    assert!(
        contains_rule(&outcome.sarif, "CWE-434"),
        "expected: upload_dir is never validated in this fixture, so a sound per-parameter \
         taint model still flags it — see rules/python/cwe-434.yaml"
    );
}

#[test]
fn vuln_variant_1_flagged() {
    let outcome = run_scan(&[&dir().join("vuln_variant_1.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-434"));
}

#[test]
fn vuln_variant_2_flagged() {
    let outcome = run_scan(&[&dir().join("vuln_variant_2.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-434"));
}

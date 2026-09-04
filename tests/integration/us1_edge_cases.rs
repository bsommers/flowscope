//! spec.md Edge Cases, using CWE-078 as the representative case (T036).
#[path = "../common/mod.rs"]
mod common;

use common::{contains_rule, rule_ids, run_scan};

fn fixture(name: &str) -> std::path::PathBuf {
    common::repo_root()
        .join("tests/fixtures/edge_cases")
        .join(name)
}

#[test]
fn retaint_after_sanitize_still_flags() {
    // `safe` is sanitized via shlex.quote, then reassigned from a *different* untrusted
    // parameter before reaching the sink — the later, unsanitized taint must still fire.
    let outcome = run_scan(&[&fixture("retaint_after_sanitize.py")]);
    assert!(contains_rule(&outcome.sarif, "CWE-078"));
}

#[test]
fn one_taint_reaching_two_sinks_produces_two_findings() {
    let outcome = run_scan(&[&fixture("one_taint_two_sinks.py")]);
    let cwe_078_count = rule_ids(&outcome.sarif)
        .iter()
        .filter(|r| *r == "CWE-078")
        .count();
    assert_eq!(
        cwe_078_count, 2,
        "expected one finding per sink call, got: {:?}",
        outcome.sarif
    );
}

#[test]
fn branch_sanitized_on_one_path_still_flags_the_reachable_one() {
    // `if mode == "safe"`: sanitized before its own os.system call, no finding there.
    // `else`: unsanitized os.system call on the same parameter — must still fire, exactly once.
    let outcome = run_scan(&[&fixture("branch_sanitized_on_one_path.py")]);
    let cwe_078_count = rule_ids(&outcome.sarif)
        .iter()
        .filter(|r| *r == "CWE-078")
        .count();
    assert_eq!(
        cwe_078_count, 1,
        "expected exactly the else-branch's finding, got: {:?}",
        outcome.sarif
    );
}

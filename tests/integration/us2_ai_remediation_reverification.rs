//! Task 3 (Phase 13, Spec 021): `RemediationCoordinator` asks the (mock) provider for a patch,
//! applies it to an in-memory copy of the affected file, writes that copy into a fresh temp
//! sandbox directory (never the real repo), and re-runs the real scan pipeline against the
//! sandboxed copy — declaring the finding resolved only once it's gone from the re-scan.
//!
//! The fixture below deliberately uses a different table name (`accounts` vs. Task 1's `users`)
//! and interpolated variable name (`account_id` vs. Task 1's `user_input`), with a different
//! sink receiver (`conn` vs. Task 1's `cursor`, both valid CWE-089 sink receivers per
//! `rules/python/cwe-089.yaml` and `rules/python/sqlalchemy.yaml`), to prove
//! `parameterize_sql_fstring` (Task 2, `src/remediation/provider/mock.rs`) generalizes
//! end-to-end through the real coordinator rather than only in Task 2's own unit tests.

use std::fs;
use std::path::PathBuf;

use flowscope::remediation::context::scan_paths;
use flowscope::remediation::provider::mock::MockProvider;
use flowscope::remediation::verify::{RemediationCoordinator, VerificationStatus};

fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules/python")
}

fn invariants_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules/invariants")
}

const VULNERABLE_SOURCE: &str = r#"import sqlite3

def lookup_account(account_id):
    query = f"SELECT * FROM accounts WHERE name = '{account_id}'"
    return conn.execute(query).fetchall()
"#;

#[test]
fn test_remediation_reverification_pass() {
    let temp_dir = tempfile::tempdir().unwrap();
    let file_path = temp_dir.path().join("db.py");
    fs::write(&file_path, VULNERABLE_SOURCE).unwrap();

    let rules_dir = rules_dir();
    let invariants_dir = invariants_dir();

    let findings = scan_paths(
        std::slice::from_ref(&file_path),
        &rules_dir,
        &invariants_dir,
        None,
    )
    .unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].cwe_id, "CWE-089");

    let provider = Box::new(MockProvider::new());
    let coordinator = RemediationCoordinator::new(provider, rules_dir, invariants_dir);
    let result = coordinator
        .coordinate_remediation(&findings[0], temp_dir.path(), 3)
        .unwrap();

    assert_eq!(result.status, VerificationStatus::VerifiedResolved);
    assert_eq!(result.attempts, 1);

    // Don't hardcode a PathBuf key ("db.py" or otherwise) — index by the finding's own file
    // field, since whether it's absolute or repo-relative is an internal detail this test
    // shouldn't need to assume.
    let patched_content = result
        .patched_files
        .get(&findings[0].file)
        .expect("patched content for the finding's target file");
    // `parameterize_sql_fstring` replaces the `{account_id}` placeholder *in place* inside the
    // quoted literal (the original had a single-quoted `'{account_id}'`), so the parameterized
    // SQL string still carries the surrounding quotes: `'?'`, not a bare `?`.
    assert!(patched_content.contains("WHERE name = '?'"));

    // SAFETY PROPERTY: `coordinate_remediation` must never write its in-memory candidate patch
    // to the real file on disk — only into a fresh, disposable temp sandbox. Confirm the
    // original file is untouched: still contains the original, unpatched vulnerable code.
    let on_disk_content = fs::read_to_string(&file_path).unwrap();
    assert_eq!(on_disk_content, VULNERABLE_SOURCE);
    assert!(on_disk_content.contains("f\"SELECT * FROM accounts WHERE name = '{account_id}'\""));
    assert!(!on_disk_content.contains("WHERE name = '?'"));
}

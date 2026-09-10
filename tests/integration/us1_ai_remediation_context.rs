//! Task 1 (Phase 13, Spec 021): a CWE-089 `Finding` produced by the real scan pipeline can be
//! turned into an isolated, LLM-ready `IsolatedFindingContext` without ever handing an LLM a
//! whole file/repo.

use std::fs;
use std::path::PathBuf;

use flowscope::remediation::context::{extract_finding_context, scan_paths};

/// Same defaults `src/cli/mod.rs` uses for `flowscope scan`/`flowscope fix`
/// (`FLOWSCOPE_RULES_DIR`-relative "rules/python", "rules/invariants"), made absolute here
/// since this test drives the pipeline in-process rather than via the built binary (whose
/// working directory `tests/common::run_scan` pins to the repo root for the same reason).
fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules/python")
}

fn invariants_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules/invariants")
}

#[test]
fn cwe_089_finding_becomes_isolated_context() {
    let temp_dir = tempfile::tempdir().expect("failed to create temp dir");

    let source = r#"import sqlite3

def handle_request(user_input):
    query = f"SELECT * FROM users WHERE name = '{user_input}'"
    return cursor.execute(query).fetchall()
"#;
    fs::write(temp_dir.path().join("handler.py"), source).expect("failed to write fixture");

    let findings = scan_paths(
        &[temp_dir.path().to_path_buf()],
        &rules_dir(),
        &invariants_dir(),
        None,
    )
    .expect("scan_paths should succeed");

    assert!(!findings.is_empty(), "Expected a CWE-089 finding");
    let finding = findings
        .iter()
        .find(|f| f.cwe_id == "CWE-089")
        .expect("Expected a CWE-089 finding among the results");

    let context = extract_finding_context(finding, temp_dir.path()).unwrap();

    assert_eq!(context.cwe_id, "CWE-089");
    assert_eq!(context.language, "python");
    assert!(!context.trace_steps.is_empty());
    assert!(
        context.code_snippets[0]
            .content
            .contains("SELECT * FROM users")
    );
}

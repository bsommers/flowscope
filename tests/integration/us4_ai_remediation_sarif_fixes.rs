//! Task 5 (Phase 13, Spec 021): `build_sarif_fixes` (`src/remediation/interactive.rs`) turns a
//! `PatchVerificationResult`'s `applied_patches` into a standalone SARIF v2.1.0 `fixes` array
//! (design spec section 4), independent of the crate's core `src/sarif` writer.
//!
//! This test constructs its `PatchVerificationResult` fixture directly rather than running the
//! full coordinator — that isolates it to `build_sarif_fixes`'s own logic (the coordinator's
//! behavior is already covered by Tasks 3/4's `us2_ai_remediation_reverification.rs` and
//! `us3_ai_remediation_polyglot_patches.rs`).

use std::collections::HashMap;
use std::fs;

use flowscope::remediation::interactive::build_sarif_fixes;
use flowscope::remediation::provider::FilePatchCandidate;
use flowscope::remediation::verify::{PatchVerificationResult, VerificationStatus};

const ORIGINAL_SOURCE: &str = r#"import sqlite3

def get_user_profile(user_id):
    query = f"SELECT * FROM users WHERE id = '{user_id}'"
    return db.cursor().execute(query).fetchall()
"#;

#[test]
fn build_sarif_fixes_matches_design_spec_shape() {
    let temp_dir = tempfile::tempdir().unwrap();
    let repo_root = temp_dir.path();
    let file_path = repo_root.join("routes/users.py");
    fs::create_dir_all(file_path.parent().unwrap()).unwrap();
    fs::write(&file_path, ORIGINAL_SOURCE).unwrap();

    // The snippet spans lines 4-5 of ORIGINAL_SOURCE (1-indexed): the assignment and the
    // return statement immediately below it.
    let original_snippet = "    query = f\"SELECT * FROM users WHERE id = '{user_id}'\"\n    return db.cursor().execute(query).fetchall()";
    let replacement_snippet =
        "    query = \"SELECT * FROM users WHERE id = ?\"\n    return db.cursor().execute(query, (user_id,)).fetchall()\n";

    let patch = FilePatchCandidate {
        file: file_path.clone(),
        original_snippet: original_snippet.to_string(),
        replacement_snippet: replacement_snippet.to_string(),
        explanation: "Use parameterized query tuple instead of string interpolation".to_string(),
    };

    let mut patched_files = HashMap::new();
    patched_files.insert(file_path.clone(), "patched content not used by this test".to_string());

    let result = PatchVerificationResult {
        status: VerificationStatus::VerifiedResolved,
        attempts: 1,
        explanation: "Sanitized query parameters to eliminate injection".to_string(),
        candidate_diff: String::new(),
        patched_files,
        applied_patches: vec![patch],
    };

    let fixes = build_sarif_fixes(&result, repo_root);

    assert_eq!(fixes.len(), 1, "expected exactly one fix entry: {fixes:?}");
    let fix = &fixes[0];

    assert_eq!(
        fix["description"]["text"],
        "Use parameterized query tuple instead of string interpolation"
    );

    let artifact_changes = fix["artifactChanges"]
        .as_array()
        .expect("artifactChanges should be an array");
    assert_eq!(artifact_changes.len(), 1);
    let artifact_change = &artifact_changes[0];

    assert_eq!(
        artifact_change["artifactLocation"]["uri"],
        "routes/users.py",
        "uri should be made relative to repo_root"
    );

    let replacements = artifact_change["replacements"]
        .as_array()
        .expect("replacements should be an array");
    assert_eq!(replacements.len(), 1);
    let replacement = &replacements[0];

    assert_eq!(replacement["deletedRegion"]["startLine"], 4);
    assert_eq!(replacement["deletedRegion"]["endLine"], 5);
    assert_eq!(replacement["insertedContent"]["text"], replacement_snippet);
}

#[test]
fn build_sarif_fixes_returns_empty_when_no_patches_were_applied() {
    let temp_dir = tempfile::tempdir().unwrap();
    let repo_root = temp_dir.path();

    let result = PatchVerificationResult {
        status: VerificationStatus::VerificationFailed {
            reason: "no fix found".to_string(),
        },
        attempts: 3,
        explanation: String::new(),
        candidate_diff: String::new(),
        patched_files: HashMap::new(),
        applied_patches: Vec::new(),
    };

    let fixes = build_sarif_fixes(&result, repo_root);
    assert!(fixes.is_empty());
}

#[test]
fn build_sarif_fixes_falls_back_to_line_one_when_snippet_not_found() {
    let temp_dir = tempfile::tempdir().unwrap();
    let repo_root = temp_dir.path();
    let file_path = repo_root.join("app.py");
    fs::write(&file_path, "print('hello')\n").unwrap();

    let patch = FilePatchCandidate {
        file: file_path.clone(),
        original_snippet: "this snippet does not appear in the file".to_string(),
        replacement_snippet: "replacement".to_string(),
        explanation: "explanation".to_string(),
    };

    let mut patched_files = HashMap::new();
    patched_files.insert(file_path, "unused".to_string());

    let result = PatchVerificationResult {
        status: VerificationStatus::VerifiedResolved,
        attempts: 1,
        explanation: String::new(),
        candidate_diff: String::new(),
        patched_files,
        applied_patches: vec![patch],
    };

    let fixes = build_sarif_fixes(&result, repo_root);
    assert_eq!(fixes.len(), 1);
    let region = &fixes[0]["artifactChanges"][0]["replacements"][0]["deletedRegion"];
    assert_eq!(region["startLine"], 1);
    assert_eq!(region["endLine"], 1);
}

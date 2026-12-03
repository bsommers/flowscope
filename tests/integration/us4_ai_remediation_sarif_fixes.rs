//! Task 5 (Phase 13, Spec 021): `build_sarif_fixes` (`src/remediation/interactive.rs`) turns a
//! `PatchVerificationResult`'s `applied_patches` into a standalone SARIF v2.1.0 `fixes` array
//! (design spec section 4), independent of the crate's core `src/sarif` writer.
//!
//! The first three tests construct their `PatchVerificationResult` fixture directly rather than
//! running the full coordinator — that isolates them to `build_sarif_fixes`'s own logic (the
//! coordinator's behavior is already covered by Tasks 3/4's `us2_ai_remediation_reverification.rs`
//! and `us3_ai_remediation_polyglot_patches.rs`).
//!
//! The last two tests, added after the Task 5 review (findings 1 and 2), instead drive the real
//! `flowscope` binary end-to-end through `fix --ai --non-interactive --export-patches-dir`, to
//! confirm (a) `build_sarif_fixes` is actually reachable from the CLI and not just a tested but
//! uncalled library function, and (b) an unverified/failed candidate is never exported alongside
//! a verified one through that same `--export-patches-dir` path.

#[path = "../common/mod.rs"]
mod common;

use std::collections::HashMap;
use std::fs;

use common::run_raw;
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
    let replacement_snippet = "    query = \"SELECT * FROM users WHERE id = ?\"\n    return db.cursor().execute(query, (user_id,)).fetchall()\n";

    let patch = FilePatchCandidate {
        file: file_path.clone(),
        original_snippet: original_snippet.to_string(),
        replacement_snippet: replacement_snippet.to_string(),
        explanation: "Use parameterized query tuple instead of string interpolation".to_string(),
    };

    let mut patched_files = HashMap::new();
    patched_files.insert(
        file_path.clone(),
        "patched content not used by this test".to_string(),
    );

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
        artifact_change["artifactLocation"]["uri"], "routes/users.py",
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

/// Task 5 review, finding 1: `build_sarif_fixes` had zero production callers — nothing in
/// `run_ai_fix` ever invoked it, so a user had no way to actually get SARIF fixes output. This
/// drives the real binary end-to-end to confirm `fix --ai --non-interactive
/// --export-patches-dir` now writes both the plain-text patch AND a
/// `finding_NNN.fixes.sarif.json` file for a verified finding.
#[test]
fn cli_ai_fix_exports_patch_and_sarif_fixes_for_verified_finding() {
    let temp_dir = tempfile::tempdir().unwrap();
    let vuln_file = temp_dir.path().join("db.py");
    fs::write(
        &vuln_file,
        "import sqlite3\n\ndef lookup_account(account_id):\n    query = f\"SELECT * FROM accounts WHERE name = '{account_id}'\"\n    return conn.execute(query).fetchall()\n",
    )
    .unwrap();
    let export_dir = temp_dir.path().join("patches");

    let outcome = run_raw(&[
        "fix",
        "--source-mode",
        "all-params",
        "--ai",
        "--non-interactive",
        "--export-patches-dir",
        export_dir.to_str().unwrap(),
        vuln_file.to_str().unwrap(),
    ]);
    assert_eq!(outcome.exit_code, 0, "stdout: {}", outcome.stdout);
    assert!(
        outcome.stdout.contains("VerifiedResolved"),
        "expected the mock provider to resolve this CWE-089 fixture: {}",
        outcome.stdout
    );

    let patch_path = export_dir.join("finding_000.patch");
    let fixes_path = export_dir.join("finding_000.fixes.sarif.json");
    assert!(
        patch_path.exists(),
        "expected the patch diff to be exported: {}",
        outcome.stdout
    );
    assert!(
        fixes_path.exists(),
        "expected a SARIF fixes JSON file to be exported alongside it: {}",
        outcome.stdout
    );

    let fixes_content = fs::read_to_string(&fixes_path).unwrap();
    let fixes_json: serde_json::Value = serde_json::from_str(&fixes_content).unwrap_or_else(|e| {
        panic!("exported SARIF fixes file was not valid JSON: {e}\n{fixes_content}")
    });
    let fixes_array = fixes_json
        .as_array()
        .expect("exported SARIF fixes file should contain a JSON array");
    assert_eq!(fixes_array.len(), 1);
    assert!(
        !fixes_array[0]["description"]["text"]
            .as_str()
            .unwrap_or_default()
            .is_empty()
    );
    assert!(fixes_array[0]["artifactChanges"][0]["artifactLocation"]["uri"].is_string());
}

/// Task 5 review, finding 2: exporting was previously gated only on `--export-patches-dir` being
/// set, with no check on `result.status` — a failed/unverified candidate's diff would be written
/// to `finding_NNN.patch` looking exactly like a verified one. This confirms a finding the mock
/// provider can't fix (its heuristic only covers the CWE-089 SQL-fstring shape, not CWE-078
/// command injection) is reported as not resolved and is NOT exported.
#[test]
fn cli_ai_fix_does_not_export_unverified_patch() {
    let temp_dir = tempfile::tempdir().unwrap();
    let vuln_file = temp_dir.path().join("cmd_vuln.py");
    fs::write(
        &vuln_file,
        "import os\n\ndef execute_user_query(query):\n    os.system(query)\n",
    )
    .unwrap();
    let export_dir = temp_dir.path().join("patches");

    let outcome = run_raw(&[
        "fix",
        "--source-mode",
        "all-params",
        "--ai",
        "--non-interactive",
        "--export-patches-dir",
        export_dir.to_str().unwrap(),
        vuln_file.to_str().unwrap(),
    ]);
    assert_eq!(outcome.exit_code, 0, "stdout: {}", outcome.stdout);
    assert!(
        outcome.stdout.contains("VerificationFailed"),
        "expected the mock provider to fail to resolve this CWE-078 fixture: {}",
        outcome.stdout
    );
    assert!(
        outcome.stdout.contains("Skipping export"),
        "expected a skip message for a non-resolved finding: {}",
        outcome.stdout
    );

    let patch_path = export_dir.join("finding_000.patch");
    let fixes_path = export_dir.join("finding_000.fixes.sarif.json");
    assert!(
        !patch_path.exists(),
        "an unverified finding's patch must never be exported: {}",
        outcome.stdout
    );
    assert!(
        !fixes_path.exists(),
        "an unverified finding's SARIF fixes must never be exported: {}",
        outcome.stdout
    );
}

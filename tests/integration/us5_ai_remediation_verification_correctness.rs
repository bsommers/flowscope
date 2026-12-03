//! Final-branch review regression tests (Phase 13, Spec 021).
//!
//! The whole-branch review reproduced, end-to-end against the shipped binary, a case where the
//! coordinator declared a patch `VerifiedResolved` when NO patch had ever been proposed and the
//! vulnerability was still fully present on disk. Three compounding causes:
//!
//!   (a) no baseline scan — "the target CWE is absent from the post-patch re-scan" was treated
//!       as proof of a fix even when the sandbox never reproduced the vulnerability at all;
//!   (b) an empty `patches` list still wrote the unmodified original into the sandbox, re-scanned
//!       it, and could reach the success branch;
//!   (c) `extract_finding_context` set `target_files` to just `finding.file`, so every OTHER file
//!       a cross-file `code_flow` passes through — including the one holding the actual sink —
//!       was invisible to the sandbox.
//!
//! Plus two more verification holes this file covers: a syntactically broken patch verifying as
//! resolved (`scan_paths` silently drops unparseable files → zero findings → "it's fixed"), and
//! the design spec's "total findings <= baseline" requirement never being checked.

#[path = "../common/mod.rs"]
mod common;

use std::fs;
use std::path::PathBuf;

use common::run_raw;
use flowscope::remediation::context::{extract_finding_context, scan_paths};
use flowscope::remediation::provider::mock::MockProvider;
use flowscope::remediation::provider::{FilePatchCandidate, LlmPatchResponse};
use flowscope::remediation::verify::{RemediationCoordinator, VerificationStatus};

fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules/python")
}

fn invariants_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules/invariants")
}

/// `entry.py` reads a tainted value and hands it to a function imported from `lib.py`; the actual
/// `os.system` sink lives in `lib.py`. The resulting CWE-078 finding's `code_flow` therefore spans
/// BOTH files.
const ENTRY_SOURCE: &str = r#"from flask import request
from lib import run_command


def handle():
    user_input = request.args.get("cmd")
    run_command(user_input)
"#;

const LIB_SOURCE: &str = r#"import os


def run_command(cmd):
    os.system(cmd)
"#;

/// THE regression test for the review's Critical 1. The mock provider has no heuristic for
/// CWE-078, so it proposes no patch at all — and the finding's sink lives in a file that the old
/// `target_files: vec![finding.file]` never copied into the sandbox. Both of those independently
/// used to produce `VerifiedResolved`.
///
/// Before the fix this asserts `VerifiedResolved` on a file that still contains `os.system(cmd)`.
/// Reverting just the `context.rs` `target_files` union makes the first assertion below fail
/// (`lib.py` missing from `target_files`); reverting just the empty-patch guard or the baseline
/// scan makes the status assertion fail.
#[test]
fn cross_file_finding_with_no_proposed_patch_is_never_verified_resolved() {
    let temp_dir = tempfile::tempdir().unwrap();
    let entry_path = temp_dir.path().join("entry.py");
    let lib_path = temp_dir.path().join("lib.py");
    fs::write(&entry_path, ENTRY_SOURCE).unwrap();
    fs::write(&lib_path, LIB_SOURCE).unwrap();

    let rules_dir = rules_dir();
    let invariants_dir = invariants_dir();

    let findings = scan_paths(
        &[temp_dir.path().to_path_buf()],
        &rules_dir,
        &invariants_dir,
        None,
    )
    .unwrap();

    // The finding we want is the CWE-078 whose trace crosses from entry.py into lib.py (the
    // scan also reports the intra-lib.py one, which isn't cross-file).
    let finding = findings
        .iter()
        .find(|f| {
            f.cwe_id == "CWE-078"
                && f.code_flow.iter().any(|s| s.file == entry_path)
                && f.code_flow.iter().any(|s| s.file == lib_path)
        })
        .expect("expected a cross-file CWE-078 finding spanning entry.py and lib.py");

    // Critical 1(c): every file the trace touches must be visible to the sandbox.
    let context = extract_finding_context(finding, temp_dir.path()).unwrap();
    assert!(
        context.target_files.contains(&entry_path),
        "target_files should include the finding's own file: {:?}",
        context.target_files
    );
    assert!(
        context.target_files.contains(&lib_path),
        "target_files must include the cross-file code_flow file holding the actual sink, \
         otherwise the sandbox re-scan comes back clean for the wrong reason: {:?}",
        context.target_files
    );
    // Verification invariant: each slice's line range must be paired with its own file,
    // ensuring accurate bounds validation across multi-file traces.
    for slice in &context.code_snippets {
        let source = fs::read_to_string(&slice.file).unwrap();
        let total = source.lines().count();
        assert!(
            slice.end_line <= total,
            "slice for {} runs past the end of that file ({} > {} lines)",
            slice.file.display(),
            slice.end_line,
            total
        );
    }

    let provider = Box::new(MockProvider::new());
    let coordinator = RemediationCoordinator::new(provider, rules_dir, invariants_dir);
    let result = coordinator
        .coordinate_remediation(finding, temp_dir.path(), 3)
        .unwrap();

    assert_ne!(
        result.status,
        VerificationStatus::VerifiedResolved,
        "no patch was ever proposed and the vulnerability is still present — this must never \
         verify as resolved (explanation: {}, diff: {})",
        result.explanation,
        result.candidate_diff
    );

    // ...and the real files must be exactly as they were.
    assert_eq!(fs::read_to_string(&entry_path).unwrap(), ENTRY_SOURCE);
    assert_eq!(fs::read_to_string(&lib_path).unwrap(), LIB_SOURCE);
    assert!(
        fs::read_to_string(&lib_path)
            .unwrap()
            .contains("os.system(cmd)")
    );
}

/// Critical 1(b) in isolation, on a single-file fixture the sandbox DOES reproduce: the provider
/// declines to patch, so there is nothing to verify. The pre-fix loop wrote the unmodified
/// original into the sandbox and re-scanned it anyway.
#[test]
fn empty_patch_set_never_verifies() {
    let temp_dir = tempfile::tempdir().unwrap();
    let file_path = temp_dir.path().join("cmd_vuln.py");
    let source = "import os\n\n\ndef execute_user_query(query):\n    os.system(query)\n";
    fs::write(&file_path, source).unwrap();

    let findings = scan_paths(
        std::slice::from_ref(&file_path),
        &rules_dir(),
        &invariants_dir(),
        None,
    )
    .unwrap();
    let finding = findings
        .iter()
        .find(|f| f.cwe_id == "CWE-078")
        .expect("expected a CWE-078 finding");

    // Three canned no-patch responses, one per attempt.
    let no_patch = || LlmPatchResponse {
        explanation: "I decline to propose a patch".to_string(),
        patches: vec![],
        raw_response: String::new(),
    };
    let provider = Box::new(MockProvider::with_responses(vec![
        no_patch(),
        no_patch(),
        no_patch(),
    ]));
    let coordinator = RemediationCoordinator::new(provider, rules_dir(), invariants_dir());
    let result = coordinator
        .coordinate_remediation(finding, temp_dir.path(), 3)
        .unwrap();

    match &result.status {
        VerificationStatus::VerificationFailed { reason } => assert!(
            reason.contains("no patch"),
            "failure reason should say no patch was proposed, got: {reason}"
        ),
        other => panic!("expected VerificationFailed, got {other:?}"),
    }
    assert!(
        result.patched_files.is_empty(),
        "an all-empty-patch run must not carry a 'patched' buffer forward"
    );
    assert_eq!(fs::read_to_string(&file_path).unwrap(), source);
}

/// Critical 2: `scan_paths` silently DROPS a file it can't parse, so a syntax-broken patch used
/// to produce zero source files, zero findings, and a false "the finding is gone" verdict. The
/// patched buffer must be parsed directly, before it ever reaches the sandbox, and an exhausted
/// run whose last attempt was a parse failure must report `SyntaxError` — the enum variant that
/// previously had no constructor anywhere in the codebase.
#[test]
fn syntactically_broken_patch_reports_syntax_error_not_resolved() {
    let temp_dir = tempfile::tempdir().unwrap();
    let file_path = temp_dir.path().join("db.py");
    let source = "import sqlite3\n\n\ndef lookup_account(account_id):\n    query = f\"SELECT * FROM accounts WHERE name = '{account_id}'\"\n    return conn.execute(query).fetchall()\n";
    fs::write(&file_path, source).unwrap();

    let findings = scan_paths(
        std::slice::from_ref(&file_path),
        &rules_dir(),
        &invariants_dir(),
        None,
    )
    .unwrap();
    let finding = findings
        .iter()
        .find(|f| f.cwe_id == "CWE-089")
        .expect("expected a CWE-089 finding");

    // Deletes the vulnerable line and leaves an unbalanced parenthesis behind: the CWE-089 sink
    // is genuinely gone, so a scan-only check would call this resolved.
    let broken = |file: &PathBuf| LlmPatchResponse {
        explanation: "Broken patch".to_string(),
        patches: vec![FilePatchCandidate {
            file: file.clone(),
            original_snippet: "    return conn.execute(query).fetchall()".to_string(),
            replacement_snippet: "    return (".to_string(),
            explanation: "oops".to_string(),
        }],
        raw_response: String::new(),
    };
    let provider = Box::new(MockProvider::with_responses(vec![
        broken(&finding.file),
        broken(&finding.file),
        broken(&finding.file),
    ]));
    let coordinator = RemediationCoordinator::new(provider, rules_dir(), invariants_dir());
    let result = coordinator
        .coordinate_remediation(finding, temp_dir.path(), 3)
        .unwrap();

    match &result.status {
        VerificationStatus::SyntaxError { message } => assert!(
            message.contains("db.py"),
            "syntax error should name the offending file, got: {message}"
        ),
        other => panic!("expected SyntaxError, got {other:?}"),
    }
    assert_eq!(fs::read_to_string(&file_path).unwrap(), source);
}

/// Important 5: the design spec requires the target finding ABSENT *and* total findings <=
/// baseline. This patch genuinely eliminates the CWE-089 but trades it for a CWE-078 and a
/// CWE-094 — two findings where the baseline had one — so it must not verify as resolved.
#[test]
fn patch_that_introduces_new_vulnerabilities_is_not_verified() {
    let temp_dir = tempfile::tempdir().unwrap();
    let file_path = temp_dir.path().join("db.py");
    let source = "import sqlite3\n\n\ndef lookup_account(account_id):\n    query = f\"SELECT * FROM accounts WHERE name = '{account_id}'\"\n    return conn.execute(query).fetchall()\n";
    fs::write(&file_path, source).unwrap();

    let findings = scan_paths(
        std::slice::from_ref(&file_path),
        &rules_dir(),
        &invariants_dir(),
        None,
    )
    .unwrap();
    assert_eq!(findings.len(), 1, "baseline should be exactly one finding");
    let finding = &findings[0];
    assert_eq!(finding.cwe_id, "CWE-089");

    let regressing = |file: &PathBuf| {
        LlmPatchResponse {
        explanation: "Trades one CWE for two others".to_string(),
        patches: vec![
            FilePatchCandidate {
                file: file.clone(),
                original_snippet: "import sqlite3".to_string(),
                replacement_snippet: "import sqlite3\nimport os".to_string(),
                explanation: "add import".to_string(),
            },
            FilePatchCandidate {
                file: file.clone(),
                original_snippet:
                    "    query = f\"SELECT * FROM accounts WHERE name = '{account_id}'\"\n    return conn.execute(query).fetchall()"
                        .to_string(),
                replacement_snippet: "    os.system(account_id)\n    return eval(account_id)"
                    .to_string(),
                explanation: "no longer SQL injection".to_string(),
            },
        ],
        raw_response: String::new(),
    }
    };
    let provider = Box::new(MockProvider::with_responses(vec![
        regressing(&finding.file),
        regressing(&finding.file),
        regressing(&finding.file),
    ]));
    let coordinator = RemediationCoordinator::new(provider, rules_dir(), invariants_dir());
    let result = coordinator
        .coordinate_remediation(finding, temp_dir.path(), 3)
        .unwrap();

    assert_ne!(
        result.status,
        VerificationStatus::VerifiedResolved,
        "a patch that removes CWE-089 but introduces CWE-078 and CWE-094 must not verify"
    );
    assert_eq!(fs::read_to_string(&file_path).unwrap(), source);
}

/// The plan's #1 global constraint, end-to-end through the real binary: without `--apply`, the
/// `--ai` path must never touch a source file — including for a finding it DOES verify as
/// resolved (this fixture is the CWE-089 shape the mock provider can actually fix, so the run
/// reaches `VerifiedResolved` and still writes nothing).
#[test]
fn cli_ai_fix_without_apply_leaves_the_file_byte_identical() {
    let temp_dir = tempfile::tempdir().unwrap();
    let vuln_file = temp_dir.path().join("db.py");
    let source = "import sqlite3\n\ndef lookup_account(account_id):\n    query = f\"SELECT * FROM accounts WHERE name = '{account_id}'\"\n    return conn.execute(query).fetchall()\n";
    fs::write(&vuln_file, source).unwrap();
    let before = fs::read(&vuln_file).unwrap();

    let outcome = run_raw(&[
        "fix",
        "--source-mode",
        "all-params",
        "--ai",
        "--non-interactive",
        vuln_file.to_str().unwrap(),
    ]);
    assert_eq!(outcome.exit_code, 0, "stdout: {}", outcome.stdout);
    assert!(
        outcome.stdout.contains("VerifiedResolved"),
        "this fixture should verify, so the no-write assertion below is meaningful: {}",
        outcome.stdout
    );
    assert!(
        !outcome.stdout.contains("Applied patch"),
        "nothing may be applied without --apply: {}",
        outcome.stdout
    );

    assert_eq!(
        fs::read(&vuln_file).unwrap(),
        before,
        "fix --ai without --apply must leave the file byte-identical"
    );
}

/// Important 6: a write whose content is byte-identical to what's on disk is not an "applied"
/// patch — it must be skipped entirely (mtime untouched) and reported honestly.
#[test]
fn write_patched_files_skips_identical_content() {
    use flowscope::remediation::interactive::write_patched_files;
    use std::collections::HashMap;

    let temp_dir = tempfile::tempdir().unwrap();
    let same = temp_dir.path().join("same.py");
    let changed = temp_dir.path().join("changed.py");
    fs::write(&same, "print('hello')\n").unwrap();
    fs::write(&changed, "print('old')\n").unwrap();
    let mtime_before = fs::metadata(&same).unwrap().modified().unwrap();

    let mut patched = HashMap::new();
    patched.insert(same.clone(), "print('hello')\n".to_string());
    patched.insert(changed.clone(), "print('new')\n".to_string());

    let outcome = write_patched_files(temp_dir.path(), &patched).unwrap();

    assert_eq!(outcome.written, vec![changed.clone()]);
    assert_eq!(outcome.unchanged, vec![same.clone()]);
    assert!(
        !outcome.summary().contains("No changes needed"),
        "one file really did change, so the summary must not claim otherwise: {}",
        outcome.summary()
    );
    assert_eq!(fs::read_to_string(&changed).unwrap(), "print('new')\n");
    assert_eq!(
        fs::metadata(&same).unwrap().modified().unwrap(),
        mtime_before,
        "an identical file must not be rewritten at all"
    );

    // All-identical: nothing was applied, and the summary says so.
    let mut all_same = HashMap::new();
    all_same.insert(same.clone(), "print('hello')\n".to_string());
    let outcome = write_patched_files(temp_dir.path(), &all_same).unwrap();
    assert!(outcome.written.is_empty());
    assert!(
        outcome.summary().contains("No changes needed"),
        "{}",
        outcome.summary()
    );
}

/// `--ai` with `--sarif` is rejected up front (the AI path needs a real `Finding` with its
/// `code_flow`, which the SARIF reconstruction path doesn't produce). The behavior existed but
/// was untested.
#[test]
fn cli_ai_fix_rejects_sarif_input() {
    let temp_dir = tempfile::tempdir().unwrap();
    let sarif_path = temp_dir.path().join("scan.sarif.json");
    fs::write(&sarif_path, r#"{"runs":[{"results":[]}]}"#).unwrap();

    let outcome = run_raw(&[
        "fix",
        "--ai",
        "--non-interactive",
        "--sarif",
        sarif_path.to_str().unwrap(),
    ]);

    assert_ne!(
        outcome.exit_code, 0,
        "--ai --sarif must exit non-zero; stdout: {} stderr: {}",
        outcome.stdout, outcome.stderr
    );
    assert!(
        outcome
            .stderr
            .contains("--ai with --sarif is not yet supported"),
        "expected an explanatory error on stderr, got: {}",
        outcome.stderr
    );
}

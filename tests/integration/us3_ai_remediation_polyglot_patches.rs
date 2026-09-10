//! Task 4 (Phase 13, Spec 021): proves the remediation coordinator built in Tasks 1-3 works
//! end-to-end on a non-Python language, not just Python. Unlike Tasks 1-3 (which lean on
//! `MockProvider`'s Python-specific SQL-fstring heuristic), this test supplies an explicit
//! `LlmPatchResponse` via `MockProvider::with_responses` for a TypeScript/Express CWE-078
//! (OS command injection) fixture, bypassing that heuristic entirely.

use std::fs;
use std::path::PathBuf;

use flowscope::remediation::context::scan_paths;
use flowscope::remediation::provider::mock::MockProvider;
use flowscope::remediation::provider::{FilePatchCandidate, LlmPatchResponse};
use flowscope::remediation::verify::{RemediationCoordinator, VerificationStatus};

fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules/python")
}

fn invariants_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules/invariants")
}

#[test]
fn test_typescript_express_remediation_pass() {
    let temp_dir = tempfile::tempdir().unwrap();
    let file_path = temp_dir.path().join("server.ts");
    // NOTE: adjusted from the task brief's sample fixture (which used
    // `import { exec } from 'child_process'` and an inline
    // `exec("ping -c 1 " + host, (err, stdout) => {...})` call with a callback argument) —
    // that form did not trigger the CWE-078 rule. Mirrored instead on the working JS fixture in
    // `tests/integration/us1_javascript_taint_detection.rs::test_express_command_injection`:
    // `const { exec } = require(...)` bare-identifier destructuring, string concatenation
    // assigned to an intermediate variable, and a single-argument `exec(cmd)` call (no
    // callback). See task-4-report.md for the full troubleshooting note.
    fs::write(
        &file_path,
        r#"
const express = require('express');
const { exec } = require('child_process');
const app = express();

app.get('/ping', (req, res) => {
    const host = req.query.host as string;
    const cmd = "ping -c 1 " + host;
    exec(cmd);
});
"#,
    )
    .unwrap();

    let rules_dir = rules_dir();
    let invariants_dir = invariants_dir();

    let findings = scan_paths(
        std::slice::from_ref(&file_path),
        &rules_dir,
        &invariants_dir,
        None,
    )
    .unwrap();
    assert!(!findings.is_empty(), "Expected a CWE-078 finding");
    assert!(findings.iter().any(|f| f.cwe_id == "CWE-078"));

    let cwe_078_finding = findings.iter().find(|f| f.cwe_id == "CWE-078").unwrap();

    let patch = LlmPatchResponse {
        explanation: "Use execFile with argument array instead of exec with string concat"
            .to_string(),
        patches: vec![FilePatchCandidate {
            file: cwe_078_finding.file.clone(), // match the REAL finding's file field, not a guessed relative path
            original_snippet: "exec(cmd);".to_string(),
            replacement_snippet: "execFile(\"ping\", [\"-c\", \"1\", host]);".to_string(),
            explanation: "Sanitized command execution".to_string(),
        }],
        raw_response: "mock ts fix".to_string(),
    };

    let provider = Box::new(MockProvider::with_responses(vec![patch]));
    let coordinator = RemediationCoordinator::new(provider, rules_dir, invariants_dir);
    let result = coordinator
        .coordinate_remediation(cwe_078_finding, temp_dir.path(), 3)
        .unwrap();

    assert_eq!(result.status, VerificationStatus::VerifiedResolved);
}

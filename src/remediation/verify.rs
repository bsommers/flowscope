//! Deterministic, sandboxed re-verification loop & auto-retry (Task 3, Phase 13/Spec 021).
//!
//! `RemediationCoordinator::coordinate_remediation` asks the configured `LlmProvider` for a
//! patch, applies it to an in-memory copy of the affected file(s), writes that copy into a
//! **fresh temp sandbox directory** (never the real repo), and re-runs the real scan pipeline
//! (`scan_paths`) against the sandboxed copy. The finding is declared resolved only if it no
//! longer reproduces in the re-scan. On failure, a description of the failure is fed back into
//! the conversation history and the provider is asked again, up to `max_attempts` times.
use crate::engine::model::Finding;
use crate::engine::SourceMode;
use crate::remediation::context::{
    extract_finding_context, scan_paths_ignoring_suppressions_with_mode,
};
use crate::remediation::provider::{
    ConversationMessage, FilePatchCandidate, LlmProvider, RemediationPromptRequest,
};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationStatus {
    VerifiedResolved,
    VerificationFailed { reason: String },
    SyntaxError { message: String },
}

#[derive(Debug, Clone)]
pub struct PatchVerificationResult {
    pub status: VerificationStatus,
    pub attempts: usize,
    pub explanation: String,
    pub candidate_diff: String,
    pub patched_files: HashMap<PathBuf, String>,
    /// The `FilePatchCandidate`s from the winning (or last, on exhaustion) attempt's
    /// `LlmPatchResponse.patches` — used by the SARIF fixes builder (Task 5) to report
    /// accurate before/after regions instead of a whole-file diff.
    pub applied_patches: Vec<crate::remediation::provider::FilePatchCandidate>,
}

pub struct RemediationCoordinator {
    pub provider: Box<dyn LlmProvider>,
    pub rules_dir: PathBuf,
    pub invariants_dir: PathBuf,
    /// Source mode for the baseline and post-patch scans. `new` uses `AllParams` so existing
    /// library-snippet tests keep reproducing. `flowscope fix` sets this from `--source-mode`.
    pub source_mode: SourceMode,
}

impl RemediationCoordinator {
    pub fn new(
        provider: Box<dyn LlmProvider>,
        rules_dir: PathBuf,
        invariants_dir: PathBuf,
    ) -> Self {
        Self {
            provider,
            rules_dir,
            invariants_dir,
            source_mode: SourceMode::AllParams,
        }
    }

    pub fn with_source_mode(mut self, source_mode: SourceMode) -> Self {
        self.source_mode = source_mode;
        self
    }

    pub fn coordinate_remediation(
        &self,
        finding: &Finding,
        repo_root: &Path,
        max_attempts: usize,
    ) -> Result<PatchVerificationResult, String> {
        let context = extract_finding_context(finding, repo_root)?;

        // Read every target file's ORIGINAL, on-disk content exactly once. This is both the
        // baseline scan's input and the starting point each attempt's in-memory candidate is
        // cloned from (design spec §3.3 step 1, "memory isolation").
        let mut original_files: HashMap<PathBuf, String> = HashMap::new();
        for target_file in &context.target_files {
            let full_path = repo_root.join(target_file);
            let content = fs::read_to_string(&full_path)
                .map_err(|e| format!("failed to read {}: {e}", full_path.display()))?;
            original_files.insert(target_file.clone(), content);
        }

        // BASELINE SCAN (design spec §3.3 step 5's "baseline findings count", and the
        // precondition the whole verification rests on). Before proposing anything, prove the
        // target finding actually reproduces in the sandbox as it is built — same files, same
        // sanitized relative path structure, same rules — with NO patch applied.
        //
        // Without this, "the target CWE is absent from the post-patch re-scan" is not evidence
        // of a fix at all: the sandbox may simply never have contained a working reproduction
        // (a cross-file trace whose sink file wasn't copied in, an import that doesn't resolve
        // once the directory structure is flattened, a rule that needs package context, ...).
        // Absence-of-evidence was previously reported as `VerifiedResolved`.
        let (baseline_sandbox, baseline_paths) =
            write_sandbox(&context.target_files, &original_files, Some(repo_root))?;
        //
        // Suppressions are disabled here exactly as in the re-scan below, so a pre-existing,
        // unrelated `# nosec` counts identically in both and `baseline_count` stays comparable.
        let baseline_findings = scan_paths_ignoring_suppressions_with_mode(
            &baseline_paths,
            &self.rules_dir,
            &self.invariants_dir,
            Some(baseline_sandbox.path()),
            self.source_mode,
        )
        .map_err(|e| format!("baseline sandbox scan failed: {e}"))?;
        // The target is identified by CWE *and* enclosing function: with suppressions disabled,
        // another same-CWE sink elsewhere in the file (suppressed or not) must not make the
        // target look like it still reproduces.
        let is_target = |f: &Finding| f.cwe_id == finding.cwe_id && f.function == finding.function;
        if !baseline_findings.iter().any(is_target) {
            return Ok(PatchVerificationResult {
                status: VerificationStatus::VerificationFailed {
                    reason: format!(
                        "{} did not reproduce in an isolated sandbox scan of its own context \
                         ({}) — cannot verify a patch against it",
                        finding.cwe_id,
                        context
                            .target_files
                            .iter()
                            .map(|p| p.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", "),
                    ),
                },
                attempts: 0,
                explanation: String::new(),
                candidate_diff: String::new(),
                patched_files: HashMap::new(),
                applied_patches: Vec::new(),
            });
        }
        let baseline_count = baseline_findings.len();
        drop(baseline_sandbox);

        let mut conversation_history: Vec<ConversationMessage> = Vec::new();
        let mut last_patched_files: HashMap<PathBuf, String> = HashMap::new();
        let mut last_patches: Vec<FilePatchCandidate> = Vec::new();
        let mut last_explanation = String::new();
        // Tracks whether any provider-proposed patch, across every attempt, ever matched one of
        // `context.target_files` and was actually applied. If this stays `false` all the way
        // through, every attempt's patch(es) silently no-op'd against the wrong file path — a
        // diagnosable condition worth surfacing distinctly in the final failure reason, since
        // otherwise it looks identical to "the LLM's fix just didn't work."
        let mut any_patch_ever_applied = false;
        let mut last_unmatched_patch_files: Vec<PathBuf> = Vec::new();
        // Did the provider ever return a non-empty `patches` list at all? Distinguishes "the LLM
        // declined to propose anything" from "the LLM proposed something that didn't work."
        let mut any_patch_ever_proposed = false;
        // The parse error from the MOST RECENT attempt, or `None` if that attempt failed for
        // some other reason (or didn't get as far as parsing). Drives the final
        // `VerificationStatus::SyntaxError` vs. `VerificationFailed` choice.
        let mut last_syntax_error: Option<String> = None;
        let mut last_provider_error: Option<String> = None;

        for attempt in 1..=max_attempts {
            let request = RemediationPromptRequest {
                context: context.clone(),
                conversation_history: conversation_history.clone(),
                custom_instructions: None,
            };

            let response = match self.provider.generate_patch(&request) {
                Ok(resp) => {
                    last_provider_error = None;
                    resp
                }
                Err(err) => {
                    if err.contains("API key") || err.contains("environment variable") {
                        return Err(err);
                    }
                    last_provider_error = Some(err.clone());
                    conversation_history.push(ConversationMessage {
                        role: "user".to_string(),
                        content: format!(
                            "Attempt {attempt}: failed to parse your response ({err}). \
                             Respond with valid JSON containing a 'patches' array and 'explanation'."
                        ),
                    });
                    continue;
                }
            };
            last_explanation = response.explanation.clone();

            // An EMPTY patch set is not a candidate. Writing the unmodified original into the
            // sandbox and re-scanning it can only ever answer "does this finding reproduce
            // here?" — never "did a patch fix it?" — yet the answer was previously routed into
            // the `VerifiedResolved` branch. A provider that declines to propose anything must
            // burn the attempt and retry, never succeed.
            if response.patches.is_empty() {
                last_syntax_error = None;
                conversation_history.push(ConversationMessage {
                    role: "user".to_string(),
                    content: format!(
                        "Attempt {attempt}: no patch was proposed, so nothing could be \
                         verified. Respond with a concrete code change that eliminates {}.",
                        finding.cwe_id
                    ),
                });
                continue;
            }
            any_patch_ever_proposed = true;

            // Build the in-memory candidate: start from the real files on disk,
            // apply every proposed patch as a literal find/replace.
            let mut in_memory_files: HashMap<PathBuf, String> = original_files.clone();
            // A patch whose `file` doesn't match any entry in `context.target_files` (e.g. a
            // provider returning a relative path when the finding's file is absolute, or vice
            // versa) must not silently no-op: without a diagnostic, the loop would burn every
            // remaining attempt and report `VerificationFailed` with no hint that the real
            // problem is a path mismatch rather than an ineffective fix.
            let mut unmatched_patch_files: Vec<PathBuf> = Vec::new();
            for patch in &response.patches {
                if let Some(buf) = in_memory_files.get_mut(&patch.file) {
                    *buf = buf.replace(&patch.original_snippet, &patch.replacement_snippet);
                    any_patch_ever_applied = true;
                } else {
                    unmatched_patch_files.push(patch.file.clone());
                }
            }
            if !unmatched_patch_files.is_empty() {
                conversation_history.push(ConversationMessage {
                    role: "user".to_string(),
                    content: format!(
                        "Attempt {attempt}: patch targeted {} but expected one of {:?} — patch ignored.",
                        unmatched_patch_files
                            .iter()
                            .map(|p| p.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", "),
                        context.target_files
                    ),
                });
            }
            last_unmatched_patch_files = unmatched_patch_files;
            last_patched_files = in_memory_files.clone();
            last_patches = response.patches.clone();

            // SYNTAX / AST VALIDATION (design spec §3.3 step 3) — parse each patched buffer
            // BEFORE it reaches the sandbox. This cannot be delegated to `scan_paths`: that
            // function is deliberately lenient (`if let Ok(sf) = parse_file(..)`) and silently
            // DROPS a file it can't parse. A patch that breaks the syntax of the only target
            // file therefore yielded zero source files, zero findings, and a "the finding is
            // gone" verdict — the worst possible failure mode. Parse it ourselves instead, and
            // feed the parse error back into the conversation for the next attempt (§3.4).
            let syntax_error = context.target_files.iter().find_map(|target_file| {
                let content = in_memory_files.get(target_file)?;
                check_syntax(target_file, content)
                    .err()
                    .map(|e| format!("{}: {e}", target_file.display()))
            });
            if let Some(message) = syntax_error {
                conversation_history.push(ConversationMessage {
                    role: "user".to_string(),
                    content: format!(
                        "Attempt {attempt} produced a syntactically invalid file ({message}). \
                         Revise the patch so every modified file still parses."
                    ),
                });
                last_syntax_error = Some(message);
                continue;
            }
            last_syntax_error = None;

            // SAFETY: `write_sandbox` writes the candidate into a brand-new temp directory,
            // preserving only sanitized relative paths — see its doc comment.
            let (temp_sandbox, sandbox_paths) =
                write_sandbox(&context.target_files, &in_memory_files, Some(repo_root))?;

            // Re-verification's own summary-cache writes must land inside this same disposable
            // `temp_sandbox` (cleaned up when it's dropped at the end of this loop iteration),
            // never the default `.flowscope/` cache dir under the real process CWD — otherwise
            // analysis summaries derived from an unverified, LLM-proposed candidate would persist
            // to a durable, non-sandboxed location, violating this plan's "0 filesystem leakage"
            // constraint even though no source file is touched.
            match scan_paths_ignoring_suppressions_with_mode(
                &sandbox_paths,
                &self.rules_dir,
                &self.invariants_dir,
                Some(temp_sandbox.path()),
                self.source_mode,
            ) {
                Ok(new_findings) => {
                    let still_present = new_findings.iter().any(is_target);
                    // Design spec §3.3 step 5: resolution requires the target finding to be
                    // ABSENT *and* the total finding count to be no worse than the baseline —
                    // a patch that trades one CWE for another has not fixed anything.
                    let introduced_new = new_findings.len() > baseline_count;
                    if !still_present && !introduced_new {
                        return Ok(PatchVerificationResult {
                            status: VerificationStatus::VerifiedResolved,
                            attempts: attempt,
                            explanation: last_explanation,
                            candidate_diff: generate_diff(&context.target_files, &in_memory_files),
                            patched_files: in_memory_files,
                            applied_patches: last_patches,
                        });
                    }
                    let failure = if still_present {
                        format!("finding {} still reproduces", finding.cwe_id)
                    } else {
                        format!(
                            "finding {} was eliminated, but the patch introduced new findings \
                             ({} total, baseline was {}): {}",
                            finding.cwe_id,
                            new_findings.len(),
                            baseline_count,
                            new_findings
                                .iter()
                                .map(|f| f.cwe_id.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    };
                    conversation_history.push(ConversationMessage {
                        role: "user".to_string(),
                        content: format!("Attempt {attempt} failed: {failure}."),
                    });
                }
                Err(err) => {
                    conversation_history.push(ConversationMessage {
                        role: "user".to_string(),
                        content: format!("Attempt {attempt} produced a parse/scan error: {err}"),
                    });
                }
            }
        }

        // Every attempt is spent. If the LAST one died on a parse error, that's specifically
        // what `VerificationStatus::SyntaxError` exists to report (design spec §3.3 step 3) —
        // it tells the user their provider is emitting code that doesn't compile, which is a
        // different problem from a fix that compiles but doesn't work.
        if let Some(message) = last_syntax_error {
            return Ok(PatchVerificationResult {
                status: VerificationStatus::SyntaxError { message },
                attempts: max_attempts,
                explanation: last_explanation,
                candidate_diff: generate_diff(&context.target_files, &last_patched_files),
                patched_files: last_patched_files,
                applied_patches: last_patches,
            });
        }

        // If not one single provider-proposed patch, across every attempt, ever matched a real
        // target file, the loop's failure isn't "the fix didn't work" — it's "no fix was ever
        // actually applied." Surface that distinctly rather than reporting an indistinguishable
        // generic failure.
        let reason = if let Some(provider_err) = last_provider_error
            && !any_patch_ever_proposed
        {
            format!(
                "Failed to eliminate {} after {max_attempts} attempts: {provider_err}",
                finding.cwe_id
            )
        } else if !any_patch_ever_proposed {
            format!(
                "Failed to eliminate {}: the provider proposed no patch in any of \
                 {max_attempts} attempts",
                finding.cwe_id
            )
        } else if !any_patch_ever_applied && !last_unmatched_patch_files.is_empty() {
            format!(
                "Failed to eliminate {} after {max_attempts} attempts: no provider-proposed \
                 patch ever matched a target file (last attempt targeted {} but expected one \
                 of {:?})",
                finding.cwe_id,
                last_unmatched_patch_files
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                context.target_files
            )
        } else {
            format!(
                "Failed to eliminate {} after {max_attempts} attempts",
                finding.cwe_id
            )
        };

        Ok(PatchVerificationResult {
            status: VerificationStatus::VerificationFailed { reason },
            attempts: max_attempts,
            explanation: last_explanation,
            candidate_diff: generate_diff(&context.target_files, &last_patched_files),
            patched_files: last_patched_files,
            applied_patches: last_patches,
        })
    }
}

/// Sanitizes a target file path into a relative path suitable for joining under a sandbox root.
///
/// Rejects any path containing `Component::ParentDir` (`..`) so sandbox writes can never escape
/// the temporary directory. Strips `repo_root` when present and collects only `Component::Normal`
/// segments so absolute paths never replace the sandbox base when joined.
fn sanitize_sandbox_relative_path(
    target_file: &Path,
    repo_root: Option<&Path>,
) -> Result<PathBuf, String> {
    if target_file
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "invalid target file path '{}': parent directory traversal ('..') is not allowed in sandbox",
            target_file.display()
        ));
    }

    let rel_candidate = if let Some(root) = repo_root {
        target_file.strip_prefix(root).unwrap_or(target_file)
    } else {
        target_file
    };

    let mut sanitized = PathBuf::new();
    for component in rel_candidate.components() {
        if let std::path::Component::Normal(part) = component {
            sanitized.push(part);
        }
    }

    if sanitized.as_os_str().is_empty() {
        let file_name = target_file.file_name().ok_or_else(|| {
            format!(
                "target file has no file name component: {}",
                target_file.display()
            )
        })?;
        sanitized.push(file_name);
    }

    Ok(sanitized)
}

/// SAFETY: writes `contents` into a brand-new temp directory, preserving sanitized relative
/// directory structure under `sandbox.path()` while rejecting any `..` traversal components and
/// stripping leading roots/prefixes. This guarantees every write stays inside the returned
/// `TempDir` while allowing multi-file patches that touch identically named files in different
/// directories (e.g., `src/a/handler.py` and `src/b/handler.py`) to coexist without collision.
///
/// The `TempDir` is returned alongside the paths and must be kept alive by the caller — dropping
/// it deletes the whole sandbox.
fn write_sandbox(
    target_files: &[PathBuf],
    contents: &HashMap<PathBuf, String>,
    repo_root: Option<&Path>,
) -> Result<(tempfile::TempDir, Vec<PathBuf>), String> {
    let sandbox = tempfile::tempdir().map_err(|e| e.to_string())?;
    let mut sandbox_paths: Vec<PathBuf> = Vec::new();
    for target_file in target_files {
        let Some(content) = contents.get(target_file) else {
            continue;
        };
        let rel_path = sanitize_sandbox_relative_path(target_file, repo_root)?;
        let sandboxed_file = sandbox.path().join(&rel_path);
        if sandbox_paths.contains(&sandboxed_file) {
            return Err(format!(
                "cannot sandbox this finding: two of its files resolve to the same sandbox path {} — \
                 writing them into the sandbox directory would clobber one with the other",
                rel_path.display()
            ));
        }
        if let Some(parent) = sandboxed_file.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&sandboxed_file, content).map_err(|e| e.to_string())?;
        sandbox_paths.push(sandboxed_file);
    }
    Ok((sandbox, sandbox_paths))
}

/// Parses `content` as `file`'s language, returning the parser's message on failure. Used for
/// design spec §3.3 step 3's syntax gate, which must NOT go through `scan_paths` — that function
/// silently drops unparseable files instead of reporting them.
fn check_syntax(file: &Path, content: &str) -> Result<(), String> {
    let result = match crate::remediation::context::detect_language(file).as_str() {
        "typescript" => crate::ir::javascript::check_javascript_syntax(file, content, true),
        "javascript" => crate::ir::javascript::check_javascript_syntax(file, content, false),
        "go" => crate::ir::golang::check_golang_syntax(file, content),
        _ => crate::ir::parser::parse_file(file, content).map(|_| ()),
    };
    result.map_err(|e| e.message)
}

fn generate_diff(target_files: &[PathBuf], patched: &HashMap<PathBuf, String>) -> String {
    let mut diff = String::new();
    for file in target_files {
        if let Some(new_content) = patched.get(file) {
            diff.push_str(&format!(
                "--- a/{}\n+++ b/{}\n",
                file.display(),
                file.display()
            ));
            diff.push_str(&format!("@@ modified lines @@\n{}\n", new_content));
        }
    }
    diff
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remediation::context::scan_paths;

    #[test]
    fn test_check_syntax_rejects_malformed_polyglot_inputs() {
        assert!(check_syntax(Path::new("app.py"), "def broken(:\n    pass").is_err());
        assert!(check_syntax(Path::new("app.js"), "function broken( { return 1;").is_err());
        assert!(
            check_syntax(
                Path::new("app.ts"),
                "export function f(x: string { return x;"
            )
            .is_err()
        );
        assert!(
            check_syntax(
                Path::new("app.tsx"),
                "export const C = () => <div><span></div>;"
            )
            .is_err()
        );
        assert!(check_syntax(Path::new("main.go"), "package main\nfunc main( { }").is_err());
    }

    #[test]
    fn test_check_syntax_accepts_valid_polyglot_inputs() {
        assert!(check_syntax(Path::new("app.py"), "def ok(x):\n    return x\n").is_ok());
        assert!(check_syntax(Path::new("app.js"), "function ok(x) { return x; }\n").is_ok());
        assert!(
            check_syntax(
                Path::new("app.ts"),
                "export function ok(x: string): string { return x; }\n"
            )
            .is_ok()
        );
        assert!(
            check_syntax(
                Path::new("app.tsx"),
                "export const C = () => <div><span>ok</span></div>;\n"
            )
            .is_ok()
        );
        assert!(check_syntax(Path::new("main.go"), "package main\nfunc main() {}\n").is_ok());
    }

    #[test]
    fn test_write_sandbox_preserves_relative_paths_for_same_basename_files() {
        let file_a = PathBuf::from("src/a/handler.py");
        let file_b = PathBuf::from("src/b/handler.py");
        let target_files = vec![file_a.clone(), file_b.clone()];
        let mut contents = HashMap::new();
        contents.insert(file_a, "def handle_a():\n    return 'a'\n".to_string());
        contents.insert(file_b, "def handle_b():\n    return 'b'\n".to_string());

        let (sandbox, paths) =
            write_sandbox(&target_files, &contents, None).expect("write_sandbox should succeed");
        assert_eq!(paths.len(), 2);

        let expected_a = sandbox.path().join("src/a/handler.py");
        let expected_b = sandbox.path().join("src/b/handler.py");
        assert!(expected_a.exists());
        assert!(expected_b.exists());
        assert_eq!(
            fs::read_to_string(&expected_a).unwrap(),
            "def handle_a():\n    return 'a'\n"
        );
        assert_eq!(
            fs::read_to_string(&expected_b).unwrap(),
            "def handle_b():\n    return 'b'\n"
        );
    }

    #[test]
    fn test_write_sandbox_rejects_parent_dir_traversal() {
        for bad_path in [
            PathBuf::from("../escape.py"),
            PathBuf::from("src/../../escape.py"),
        ] {
            let target_files = vec![bad_path.clone()];
            let mut contents = HashMap::new();
            contents.insert(bad_path, "print('escape')\n".to_string());

            let err = write_sandbox(&target_files, &contents, None)
                .expect_err("parent directory traversal should be rejected");
            assert!(
                err.contains(".."),
                "expected error message to mention '..', got: {err}"
            );
        }
    }

    #[test]
    fn test_suppression_only_patch_is_rejected_by_verifier() {
        use crate::remediation::provider::LlmPatchResponse;

        struct SuppressionOnlyProvider {
            target_file: PathBuf,
        }
        impl LlmProvider for SuppressionOnlyProvider {
            fn name(&self) -> &str {
                "suppression-test"
            }
            fn generate_patch(
                &self,
                _request: &RemediationPromptRequest,
            ) -> Result<LlmPatchResponse, String> {
                Ok(LlmPatchResponse {
                    explanation: "Added suppression comment".to_string(),
                    patches: vec![FilePatchCandidate {
                        file: self.target_file.clone(),
                        original_snippet: "    os.system(cmd)".to_string(),
                        replacement_snippet: "    os.system(cmd)  # nosec".to_string(),
                        explanation: "Added nosec comment".to_string(),
                    }],
                    raw_response: String::new(),
                })
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("vuln.py");
        let src = "import os\nfrom flask import request\n\n@app.route('/run')\ndef run():\n    cmd = request.args.get('cmd')\n    os.system(cmd)\n";
        fs::write(&file_path, src).expect("write vuln.py");

        let rules_dir = PathBuf::from("rules");
        let invariants_dir = PathBuf::from("rules/invariants");
        let findings = scan_paths(
            std::slice::from_ref(&file_path),
            &rules_dir,
            &invariants_dir,
            Some(dir.path()),
        )
        .expect("scan_paths");
        let finding = findings
            .iter()
            .find(|f| f.cwe_id == "CWE-078")
            .expect("initial CWE-078 finding");

        let coordinator = RemediationCoordinator::new(
            Box::new(SuppressionOnlyProvider {
                target_file: file_path,
            }),
            rules_dir,
            invariants_dir,
        );
        let res = coordinator
            .coordinate_remediation(finding, dir.path(), 1)
            .expect("coordinate_remediation");
        assert!(
            matches!(res.status, VerificationStatus::VerificationFailed { .. }),
            "a patch that only adds `# nosec` must NOT be VerifiedResolved: got {:?}",
            res.status
        );
    }

    #[test]
    fn test_genuine_fix_accepted_when_file_has_preexisting_suppression() {
        use crate::remediation::provider::LlmPatchResponse;

        struct GenuineFixProvider {
            target_file: PathBuf,
        }
        impl LlmProvider for GenuineFixProvider {
            fn name(&self) -> &str {
                "genuine-fix-test"
            }
            fn generate_patch(
                &self,
                _request: &RemediationPromptRequest,
            ) -> Result<LlmPatchResponse, String> {
                Ok(LlmPatchResponse {
                    explanation: "Use shell=False".to_string(),
                    patches: vec![FilePatchCandidate {
                        file: self.target_file.clone(),
                        original_snippet: "    os.system(cmd)\n".to_string(),
                        replacement_snippet: "    subprocess.run(['echo', cmd], shell=False)\n"
                            .to_string(),
                        explanation: "Use shell=False".to_string(),
                    }],
                    raw_response: String::new(),
                })
            }
        }

        // `legacy` carries a pre-existing, user-accepted suppression. The baseline and the
        // re-scan must count it the same way, or every genuine fix of `run` looks like it
        // "introduced" a finding.
        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("vuln.py");
        let src = "import os\nimport subprocess\nfrom flask import request\n\n@app.route('/run')\ndef run():\n    cmd = request.args.get('cmd')\n    os.system(cmd)\n\n@app.route('/legacy')\ndef legacy():\n    other = request.args.get('other')\n    os.system(other)  # nosec\n";
        fs::write(&file_path, src).expect("write vuln.py");

        let rules_dir = PathBuf::from("rules");
        let invariants_dir = PathBuf::from("rules/invariants");
        let findings = scan_paths(
            std::slice::from_ref(&file_path),
            &rules_dir,
            &invariants_dir,
            Some(dir.path()),
        )
        .expect("scan_paths");
        let finding = findings
            .iter()
            .find(|f| f.cwe_id == "CWE-078" && f.function == "run")
            .expect("initial CWE-078 finding in run");

        let coordinator = RemediationCoordinator::new(
            Box::new(GenuineFixProvider {
                target_file: file_path,
            }),
            rules_dir,
            invariants_dir,
        );
        let res = coordinator
            .coordinate_remediation(finding, dir.path(), 1)
            .expect("coordinate_remediation");
        assert!(
            matches!(res.status, VerificationStatus::VerifiedResolved),
            "a genuine fix must be accepted despite an unrelated pre-existing suppression: got {:?}",
            res.status
        );
    }

    #[test]
    fn test_verifier_retries_when_first_llm_reply_errors() {
        use crate::remediation::provider::LlmPatchResponse;
        use std::sync::Mutex;

        struct FlakyJsonProvider {
            target_file: PathBuf,
            calls: Mutex<usize>,
        }
        impl LlmProvider for FlakyJsonProvider {
            fn name(&self) -> &str {
                "flaky-json-test"
            }
            fn generate_patch(
                &self,
                _request: &RemediationPromptRequest,
            ) -> Result<LlmPatchResponse, String> {
                let mut count = self.calls.lock().unwrap();
                *count += 1;
                if *count == 1 {
                    return Err("provider reply contained no JSON array or object".to_string());
                }
                Ok(LlmPatchResponse {
                    explanation: "Use shell=False".to_string(),
                    patches: vec![FilePatchCandidate {
                        file: self.target_file.clone(),
                        original_snippet: "import os\nfrom flask import request\n\n@app.route('/run')\ndef run():\n    cmd = request.args.get('cmd')\n    os.system(cmd)".to_string(),
                        replacement_snippet: "import subprocess\nfrom flask import request\n\n@app.route('/run')\ndef run():\n    cmd = request.args.get('cmd')\n    subprocess.run(['echo', cmd], shell=False)".to_string(),
                        explanation: "Use shell=False".to_string(),
                    }],
                    raw_response: String::new(),
                })
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("vuln.py");
        let src = "import os\nfrom flask import request\n\n@app.route('/run')\ndef run():\n    cmd = request.args.get('cmd')\n    os.system(cmd)\n";
        fs::write(&file_path, src).expect("write vuln.py");

        let rules_dir = PathBuf::from("rules");
        let invariants_dir = PathBuf::from("rules/invariants");
        let findings = scan_paths(
            std::slice::from_ref(&file_path),
            &rules_dir,
            &invariants_dir,
            Some(dir.path()),
        )
        .expect("scan_paths");
        let finding = findings
            .iter()
            .find(|f| f.cwe_id == "CWE-078")
            .expect("initial CWE-078 finding");

        let coordinator = RemediationCoordinator::new(
            Box::new(FlakyJsonProvider {
                target_file: file_path,
                calls: Mutex::new(0),
            }),
            rules_dir,
            invariants_dir,
        );
        let res = coordinator
            .coordinate_remediation(finding, dir.path(), 2)
            .expect("coordinate_remediation");
        assert_eq!(res.attempts, 2);
        assert!(
            matches!(res.status, VerificationStatus::VerifiedResolved),
            "expected retry after malformed first reply to succeed, got {:?}",
            res.status
        );
    }
}

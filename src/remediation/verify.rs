//! Deterministic, sandboxed re-verification loop & auto-retry (Task 3, Phase 13/Spec 021).
//!
//! `RemediationCoordinator::coordinate_remediation` asks the configured `LlmProvider` for a
//! patch, applies it to an in-memory copy of the affected file(s), writes that copy into a
//! **fresh temp sandbox directory** (never the real repo), and re-runs the real scan pipeline
//! (`scan_paths`) against the sandboxed copy. The finding is declared resolved only if it no
//! longer reproduces in the re-scan. On failure, a description of the failure is fed back into
//! the conversation history and the provider is asked again, up to `max_attempts` times.
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use crate::engine::model::Finding;
use crate::remediation::context::{extract_finding_context, scan_paths};
use crate::remediation::provider::{
    ConversationMessage, FilePatchCandidate, LlmProvider, RemediationPromptRequest,
};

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
}

impl RemediationCoordinator {
    pub fn new(provider: Box<dyn LlmProvider>, rules_dir: PathBuf, invariants_dir: PathBuf) -> Self {
        Self { provider, rules_dir, invariants_dir }
    }

    pub fn coordinate_remediation(
        &self,
        finding: &Finding,
        repo_root: &Path,
        max_attempts: usize,
    ) -> Result<PatchVerificationResult, String> {
        let context = extract_finding_context(finding, repo_root)?;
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

        for attempt in 1..=max_attempts {
            let request = RemediationPromptRequest {
                context: context.clone(),
                conversation_history: conversation_history.clone(),
                custom_instructions: None,
            };

            let response = self.provider.generate_patch(&request)?;
            last_explanation = response.explanation.clone();

            // Build the in-memory candidate: start from the real files on disk,
            // apply every proposed patch as a literal find/replace.
            let mut in_memory_files: HashMap<PathBuf, String> = HashMap::new();
            for target_file in &context.target_files {
                let full_path = repo_root.join(target_file);
                let content = fs::read_to_string(&full_path)
                    .map_err(|e| format!("failed to read {}: {e}", full_path.display()))?;
                in_memory_files.insert(target_file.clone(), content);
            }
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

            // SAFETY: write the candidate into a brand-new temp directory,
            // keyed ONLY by each file's `file_name()` — never by its original
            // (possibly absolute) path. `PathBuf::join` with an absolute
            // argument replaces the base entirely rather than nesting under
            // it, so joining an absolute `target_file` directly onto the
            // sandbox root could silently write outside the sandbox and
            // overwrite a real file. Using only the file name guarantees
            // every write stays inside `temp_sandbox`, satisfying this
            // plan's "0 filesystem leakage" constraint regardless of
            // whether `finding.file` is absolute or repo-relative.
            let temp_sandbox = tempfile::tempdir().map_err(|e| e.to_string())?;
            let mut sandbox_paths = Vec::new();
            for (target_file, content) in &in_memory_files {
                let file_name = target_file.file_name().ok_or_else(|| {
                    format!("target file has no file name component: {}", target_file.display())
                })?;
                let sandboxed_file = temp_sandbox.path().join(file_name);
                fs::write(&sandboxed_file, content).map_err(|e| e.to_string())?;
                sandbox_paths.push(sandboxed_file);
            }

            // Re-verification's own summary-cache writes must land inside this same disposable
            // `temp_sandbox` (cleaned up when it's dropped at the end of this loop iteration),
            // never the default `.flowscope/` cache dir under the real process CWD — otherwise
            // analysis summaries derived from an unverified, LLM-proposed candidate would persist
            // to a durable, non-sandboxed location, violating this plan's "0 filesystem leakage"
            // constraint even though no source file is touched.
            match scan_paths(
                &sandbox_paths,
                &self.rules_dir,
                &self.invariants_dir,
                Some(temp_sandbox.path()),
            ) {
                Ok(new_findings) => {
                    let still_present = new_findings.iter().any(|f| f.cwe_id == finding.cwe_id);
                    if !still_present {
                        return Ok(PatchVerificationResult {
                            status: VerificationStatus::VerifiedResolved,
                            attempts: attempt,
                            explanation: last_explanation,
                            candidate_diff: generate_diff(&context.target_files, &in_memory_files),
                            patched_files: in_memory_files,
                            applied_patches: last_patches,
                        });
                    }
                    conversation_history.push(ConversationMessage {
                        role: "user".to_string(),
                        content: format!(
                            "Attempt {attempt} failed: finding {} still reproduces.",
                            finding.cwe_id
                        ),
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

        // If not one single provider-proposed patch, across every attempt, ever matched a real
        // target file, the loop's failure isn't "the fix didn't work" — it's "no fix was ever
        // actually applied." Surface that distinctly rather than reporting an indistinguishable
        // generic failure.
        let reason = if !any_patch_ever_applied && !last_unmatched_patch_files.is_empty() {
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

fn generate_diff(target_files: &[PathBuf], patched: &HashMap<PathBuf, String>) -> String {
    let mut diff = String::new();
    for file in target_files {
        if let Some(new_content) = patched.get(file) {
            diff.push_str(&format!("--- a/{}\n+++ b/{}\n", file.display(), file.display()));
            diff.push_str(&format!("@@ modified lines @@\n{}\n", new_content));
        }
    }
    diff
}

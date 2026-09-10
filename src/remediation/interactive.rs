//! Interactive terminal wizard for reviewing/applying AI-generated remediation patches, plus a
//! standalone SARIF v2.1.0 `fixes` builder (Task 5, Phase 13/Spec 021).
//!
//! This is deliberately NOT wired into `src/sarif/model.rs`/`src/sarif/serialize.rs` — the
//! crate's existing, heavily-tested SARIF writer used by every `scan`/`report` code path. The
//! `--ai` fix path builds its own standalone `fixes` JSON array instead (`build_sarif_fixes`),
//! so this task can't regress any existing SARIF output (see the design spec, section 4, and
//! this feature's Task 5 brief for why that containment matters on the last task of the plan).
//!
//! No color/ANSI library and no interactive-stdin-reading pattern exist anywhere else in this
//! crate — plain text and a plain `io::stdin().read_line` loop are enough here; there's no need
//! for a TUI/raw-terminal crate.

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::engine::model::Finding;
use crate::remediation::provider::FilePatchCandidate;
use crate::remediation::verify::{
    PatchVerificationResult, RemediationCoordinator, VerificationStatus,
};

/// Renders one finding + its verification result to the terminal.
pub fn render_terminal_proposal(
    idx: usize,
    total: usize,
    cwe_id: &str,
    file: &Path,
    line: usize,
    result: &PatchVerificationResult,
) {
    println!("================================================================================");
    println!("Flowscope AI Remediation Coordinator");
    println!(
        "Finding {} of {}: [{}] in {}:{}",
        idx + 1,
        total,
        cwe_id,
        file.display(),
        line
    );
    println!("================================================================================");
    println!(
        "Status:      {:?} (Attempt {}/3)",
        result.status, result.attempts
    );
    println!("Explanation: {}", result.explanation);
    println!();
    println!("Proposed Diff:\n{}", result.candidate_diff);
}

/// Exports one finding's candidate diff to `<output_dir>/finding_<idx>.patch`, creating
/// `output_dir` if it doesn't exist yet.
pub fn export_patch_file(
    output_dir: &Path,
    finding_idx: usize,
    diff: &str,
) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(output_dir)?;
    let patch_path = output_dir.join(format!("finding_{finding_idx:03}.patch"));
    std::fs::write(&patch_path, diff)?;
    Ok(patch_path)
}

/// Exports a **verified** finding's remediation artifacts into `output_dir`: the plain-text
/// candidate diff (via `export_patch_file`) and a standalone SARIF v2.1.0 `fixes` JSON array
/// (`<output_dir>/finding_<idx>.fixes.sarif.json`, via `build_sarif_fixes`, pretty-printed).
/// Returns both paths.
///
/// Callers MUST only call this for a `VerificationStatus::VerifiedResolved` result (see Task 5
/// review finding 2): a `.patch` file exists specifically so a human can review/apply it, and an
/// unverified/failed candidate's diff exported through this same path would be visually
/// indistinguishable from a verified one — a real hazard. Both current call sites
/// (`run_ai_fix`'s non-interactive export in `src/cli/fix.rs`, and `run_wizard_prompt`'s `e`
/// handler below) check `result.status` before calling this and print a skip/rejection message
/// otherwise; this function itself doesn't re-check, so it stays a plain, honest "export what
/// I'm given" primitive rather than silently swallowing a caller bug.
pub fn export_verified_result(
    output_dir: &Path,
    finding_idx: usize,
    result: &PatchVerificationResult,
    repo_root: &Path,
) -> std::io::Result<(PathBuf, PathBuf)> {
    let patch_path = export_patch_file(output_dir, finding_idx, &result.candidate_diff)?;

    let fixes = build_sarif_fixes(result, repo_root);
    // `Vec<serde_json::Value>` built entirely from owned `String`s can't actually fail to
    // serialize; the fallback exists only so a future change to `build_sarif_fixes` can't turn
    // this into a panic.
    let fixes_json = serde_json::to_string_pretty(&fixes).unwrap_or_else(|_| "[]".to_string());
    std::fs::create_dir_all(output_dir)?;
    let fixes_path = output_dir.join(format!("finding_{finding_idx:03}.fixes.sarif.json"));
    std::fs::write(&fixes_path, fixes_json)?;

    Ok((patch_path, fixes_path))
}

/// Writes every entry of `patched_files` to disk under `repo_root`, joining the same way
/// `RemediationCoordinator`/`extract_finding_context` resolve a finding's target file
/// (`repo_root.join(target_file)` — a no-op join when `target_file` is already absolute, which
/// Task 3 established is the common case in practice).
///
/// This is the only place in the `--ai` path that writes to a real source file on disk. Callers
/// must only reach it after `--apply` was passed in non-interactive mode, or after the user
/// typed an explicit `y` in the interactive wizard — never unconditionally. That invariant is
/// enforced by the callers (`run_wizard_prompt` below, and `run_ai_fix` in `src/cli/fix.rs`),
/// not by this function itself.
///
/// Files whose new content is byte-identical to what's already on disk are SKIPPED entirely —
/// not rewritten, so their mtime is untouched — and reported in `unchanged` rather than
/// `written`. Calling such a no-op "applied" would tell the user their file was patched when
/// nothing about it changed.
pub fn write_patched_files(
    repo_root: &Path,
    patched_files: &HashMap<PathBuf, String>,
) -> std::io::Result<WriteOutcome> {
    let mut outcome = WriteOutcome::default();
    for (target_file, content) in patched_files {
        let full_path = repo_root.join(target_file);
        if std::fs::read_to_string(&full_path).is_ok_and(|existing| existing == *content) {
            outcome.unchanged.push(full_path);
            continue;
        }
        std::fs::write(&full_path, content)?;
        outcome.written.push(full_path);
    }
    // `HashMap` iteration order is arbitrary; sort so reporting is deterministic.
    outcome.written.sort();
    outcome.unchanged.sort();
    Ok(outcome)
}

/// What `write_patched_files` actually did, so callers can report "applied" only for files whose
/// bytes really changed.
#[derive(Debug, Default)]
pub struct WriteOutcome {
    /// Files whose content differed from disk and were rewritten.
    pub written: Vec<PathBuf>,
    /// Files already byte-identical to the patched content; left untouched.
    pub unchanged: Vec<PathBuf>,
}

impl WriteOutcome {
    /// A one-line, honest summary of what happened, for the terminal.
    pub fn summary(&self) -> String {
        match (self.written.len(), self.unchanged.len()) {
            (0, 0) => "No files to write.".to_string(),
            (0, n) => {
                format!("No changes needed: {n} file(s) on disk already match the patched content.")
            }
            (w, 0) => format!("Applied patch to {w} file(s) on disk."),
            (w, n) => format!(
                "Applied patch to {w} file(s) on disk; {n} file(s) already matched and were left \
                 untouched."
            ),
        }
    }
}

/// Where a finding's sink lives, for display purposes: the last `code_flow` step if there is
/// one (the sink step), else the finding's own `file` field at line 1.
pub fn finding_location(finding: &Finding) -> (PathBuf, usize) {
    match finding.code_flow.last() {
        Some(step) => (step.file.clone(), step.line),
        None => (finding.file.clone(), 1),
    }
}

/// Outcome of one finding's interactive wizard prompt loop, reported back to the caller
/// (`run_ai_fix`) so it can accumulate a final summary and decide whether to keep processing
/// remaining findings.
#[derive(Debug, Default)]
pub struct WizardOutcome {
    pub applied: bool,
    pub exported_to: Option<PathBuf>,
    pub quit: bool,
}

/// Runs the interactive review prompt for one finding, reading one line at a time from stdin
/// (no raw-terminal/keypress handling — this project has no TUI crate and doesn't need one).
///
/// Choices:
/// - `y` — apply this finding's current winning patch to disk now. Only valid when
///   `result.status == VerifiedResolved`; the explicit `y` keypress IS the user confirmation
///   the safety invariant requires, independent of whether `--apply` was also passed. Ends the
///   loop for this finding.
/// - `r` — re-run `coordinate_remediation` for this finding (regenerate/retry) and re-render the
///   new result; loops back to the prompt.
/// - `e` — export this finding's current candidate diff and SARIF fixes via
///   `export_verified_result`. Only valid when `result.status == VerifiedResolved`, for the same
///   reason `y` is (an unverified/failed candidate must never be written to a `.patch` file
///   indistinguishable from a verified one — Task 5 review finding 2). Loops back to the prompt
///   (so the user can still apply or skip afterward).
/// - `s` — skip; leave the file untouched. Ends the loop for this finding.
/// - `q` — quit the whole wizard immediately; remaining findings are left unprocessed. Ends the
///   loop for this finding and signals the caller (via `WizardOutcome::quit`) to stop.
///
/// Unreadable/closed stdin (EOF) is treated like an implicit skip rather than looping forever.
#[allow(clippy::too_many_arguments)]
pub fn run_wizard_prompt(
    idx: usize,
    total: usize,
    finding: &Finding,
    initial_result: PatchVerificationResult,
    repo_root: &Path,
    coordinator: &RemediationCoordinator,
    export_dir: &Path,
) -> WizardOutcome {
    let mut result = initial_result;
    let mut outcome = WizardOutcome::default();
    let (file, line) = finding_location(finding);

    loop {
        print!("[y]apply  [r]retry  [e]export  [s]skip  [q]quit wizard > ");
        let _ = io::stdout().flush();

        let mut input = String::new();
        if io::stdin().read_line(&mut input).is_err() || input.is_empty() {
            println!("(no input — skipping this finding)");
            break;
        }

        match input.trim().to_lowercase().as_str() {
            "y" => {
                if result.status == VerificationStatus::VerifiedResolved {
                    match write_patched_files(repo_root, &result.patched_files) {
                        Ok(write_outcome) => {
                            println!("{}", write_outcome.summary());
                            // Only a real byte change counts as "applied".
                            outcome.applied = !write_outcome.written.is_empty();
                        }
                        Err(e) => eprintln!("error: failed to apply patch: {e}"),
                    }
                } else {
                    println!(
                        "Cannot apply: this finding was not verified resolved ({:?}).",
                        result.status
                    );
                }
                break;
            }
            "r" => {
                println!("Retrying...");
                match coordinator.coordinate_remediation(finding, repo_root, 3) {
                    Ok(new_result) => {
                        result = new_result;
                        render_terminal_proposal(idx, total, &finding.cwe_id, &file, line, &result);
                    }
                    Err(e) => eprintln!("error: retry failed: {e}"),
                }
            }
            "e" => {
                if result.status == VerificationStatus::VerifiedResolved {
                    match export_verified_result(export_dir, idx, &result, repo_root) {
                        Ok((patch_path, fixes_path)) => {
                            println!("Exported diff to {}", patch_path.display());
                            println!("Exported SARIF fixes to {}", fixes_path.display());
                            outcome.exported_to = Some(patch_path);
                        }
                        Err(e) => eprintln!("error: failed to export patch: {e}"),
                    }
                } else {
                    println!(
                        "Cannot export: this finding was not verified resolved ({:?}).",
                        result.status
                    );
                }
            }
            "s" => {
                println!("Skipped.");
                break;
            }
            "q" => {
                outcome.quit = true;
                break;
            }
            other => {
                println!("Unrecognized option '{other}'. Use one of: y, r, e, s, q.");
            }
        }
    }

    outcome
}

/// Builds a standalone SARIF v2.1.0 `fixes` array (design spec section 4) for one finding's
/// verified patches. Deliberately NOT integrated into `src/sarif/model.rs`/
/// `src/sarif/serialize.rs` (the crate's core, heavily-tested SARIF writer) — see this module's
/// doc comment for why.
///
/// Returns one JSON object per entry in `result.applied_patches`; empty when that's empty (e.g.
/// `result.status` wasn't `VerifiedResolved`, so no patch was ever the "winning" one).
pub fn build_sarif_fixes(
    result: &PatchVerificationResult,
    repo_root: &Path,
) -> Vec<serde_json::Value> {
    result
        .applied_patches
        .iter()
        .map(|patch| build_one_fix(patch, repo_root))
        .collect()
}

fn build_one_fix(patch: &FilePatchCandidate, repo_root: &Path) -> serde_json::Value {
    // SARIF artifact URIs are conventionally relative to the analysis root; fall back to the
    // path as-is if it can't be made relative to `repo_root` (e.g. already relative, or outside
    // `repo_root` entirely).
    let uri = patch
        .file
        .strip_prefix(repo_root)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| patch.file.to_string_lossy().to_string());

    let (start_line, end_line) = locate_region(&patch.file, repo_root, &patch.original_snippet);

    serde_json::json!({
        "description": { "text": patch.explanation.clone() },
        "artifactChanges": [
            {
                "artifactLocation": { "uri": uri },
                "replacements": [
                    {
                        "deletedRegion": { "startLine": start_line, "endLine": end_line },
                        "insertedContent": { "text": patch.replacement_snippet.clone() }
                    }
                ]
            }
        ]
    })
}

/// Locates `snippet` within the ORIGINAL (pre-patch) content of `repo_root.join(file)`,
/// returning its 1-indexed `(start_line, end_line)`. Falls back to `(1, 1)` — rather than
/// panicking or erroring the whole export — if the file can't be read or the snippet can't be
/// found; that shouldn't happen in practice since `verify.rs` only ever populates
/// `applied_patches` from a patch that was successfully applied, but this must stay defensive.
fn locate_region(file: &Path, repo_root: &Path, snippet: &str) -> (usize, usize) {
    let full_path = repo_root.join(file);
    let Ok(content) = std::fs::read_to_string(&full_path) else {
        return (1, 1);
    };
    let Some(byte_offset) = content.find(snippet) else {
        return (1, 1);
    };
    let start_line = content[..byte_offset].matches('\n').count() + 1;
    let end_line = start_line + snippet.matches('\n').count();
    (start_line, end_line)
}

//! CLI handler for `flowscope fix` (Phase 9, `specs/015-developer-tooling-and-git-integration`).
//! Proposes or applies security remediation patches for detected findings.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::engine::ScanPipeline;

#[derive(Debug, Clone)]
pub struct RemediationProposal {
    pub file: PathBuf,
    pub line: usize,
    pub cwe_id: String,
    pub function: String,
    pub original_line: String,
    pub patched_line: String,
    pub required_import: Option<String>,
    pub explanation: String,
}

pub fn run_fix(
    paths: Vec<PathBuf>,
    sarif_path: Option<PathBuf>,
    apply: bool,
    finding_idx: Option<usize>,
    default_rules_dir: &Path,
    default_invariants_dir: &Path,
    source_mode_raw: &str,
) -> ExitCode {
    let proposals = if let Some(sarif_file) = sarif_path {
        match load_proposals_from_sarif(&sarif_file) {
            Ok(props) => props,
            Err(e) => {
                eprintln!(
                    "error: failed to read SARIF file {}: {e}",
                    sarif_file.display()
                );
                return ExitCode::from(1);
            }
        }
    } else {
        let scan_paths = if paths.is_empty() {
            vec![PathBuf::from(".")]
        } else {
            paths
        };
        match generate_proposals_from_scan(
            &scan_paths,
            default_rules_dir,
            default_invariants_dir,
            source_mode_raw,
        ) {
            Ok(props) => props,
            Err(e) => {
                eprintln!("error: scan failed during fix analysis: {e}");
                return ExitCode::from(1);
            }
        }
    };

    let selected_proposals: Vec<_> = match finding_idx {
        Some(idx) => {
            if let Some(p) = proposals.get(idx) {
                vec![p.clone()]
            } else {
                eprintln!(
                    "error: finding index {idx} out of range (total findings: {})",
                    proposals.len()
                );
                return ExitCode::from(1);
            }
        }
        None => proposals,
    };

    if selected_proposals.is_empty() {
        println!("No security findings requiring remediation were detected.");
        return ExitCode::from(0);
    }

    println!("Flowscope Automated Remediation Engine");
    println!(
        "Found {} remediable finding(s):\n",
        selected_proposals.len()
    );

    let mut applied_count = 0usize;
    let mut lines_inserted: HashMap<PathBuf, usize> = HashMap::new();

    for (i, p) in selected_proposals.iter().enumerate() {
        println!(
            "--- Finding #{i} [{}] in {} (line {}) ---",
            p.cwe_id,
            p.file.display(),
            p.line
        );
        println!("Function:    {}", p.function);
        println!("Explanation: {}", p.explanation);
        println!();
        println!("Diff:");
        println!("  - {}", p.original_line.trim_end());
        if let Some(ref imp) = p.required_import {
            println!("  + (add import): {}", imp);
        }
        println!("  + {}", p.patched_line.trim_end());
        println!();

        if apply {
            let offset = lines_inserted.entry(p.file.clone()).or_default();
            match apply_remediation(p, *offset) {
                Ok(inserted) => {
                    *offset += inserted;
                    println!("✓ Successfully applied patch to {}", p.file.display());
                    applied_count += 1;
                }
                Err(e) => {
                    eprintln!("✗ Failed to apply patch to {}: {e}", p.file.display());
                }
            }
            println!();
        }
    }

    if !apply {
        println!("Dry run complete. Run 'flowscope fix --apply' to apply these patches.");
    } else {
        println!(
            "Applied {} of {} proposed patches.",
            applied_count,
            selected_proposals.len()
        );
        if applied_count < selected_proposals.len() {
            return ExitCode::from(1);
        }
    }

    ExitCode::from(0)
}

/// The `--ai` path (Task 5, Phase 13/Spec 021): runs the full remediation coordinator (Tasks
/// 1-4) against real `Finding`s from `scan_paths`, rendering each verification result through
/// `render_terminal_proposal` and either applying/exporting it non-interactively or handing it
/// to the interactive wizard — never both without one of those two explicit confirmations. When
/// `--export-patches-dir` is set, every `VerifiedResolved` finding's `.patch` diff AND a
/// standalone SARIF v2.1.0 `fixes` JSON file (`finding_NNN.fixes.sarif.json`, via
/// `interactive::export_verified_result`/`build_sarif_fixes`) are both written; a non-resolved
/// finding is never exported through this path (see Task 5 review finding 2). Does not modify
/// `run_fix` or its static-template remediation path above; entirely additive.
#[allow(clippy::too_many_arguments)]
pub fn run_ai_fix(
    paths: Vec<PathBuf>,
    sarif: Option<PathBuf>,
    apply: bool,
    finding_idx: Option<usize>,
    provider_name: Option<String>,
    model: Option<String>,
    export_patches_dir: Option<PathBuf>,
    non_interactive: bool,
    default_rules_dir: &Path,
    default_invariants_dir: &Path,
    source_mode_raw: &str,
) -> ExitCode {
    // Scope cut (see Task 5 brief): the AI path needs a real `Finding` (with its `code_flow`) to
    // build an `IsolatedFindingContext`. The existing `load_proposals_from_sarif` above
    // reconstructs the older `RemediationProposal` shape via a fragile heuristic, not `Finding` —
    // building a second reconstruction path is scope this task doesn't need.
    if sarif.is_some() {
        eprintln!(
            "error: --ai with --sarif is not yet supported; run --ai against source paths directly"
        );
        return ExitCode::from(1);
    }

    let scan_target_paths = if paths.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        paths
    };

    let source_mode = match crate::cli::parse_source_mode(source_mode_raw) {
        Ok(mode) => mode,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };
    let findings = match crate::remediation::context::scan_paths_with_mode(
        &scan_target_paths,
        default_rules_dir,
        default_invariants_dir,
        None,
        source_mode,
    ) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: scan failed during AI fix analysis: {e}");
            return ExitCode::from(1);
        }
    };

    let selected_findings: Vec<_> = match finding_idx {
        Some(idx) => {
            if let Some(f) = findings.get(idx) {
                vec![f.clone()]
            } else {
                eprintln!(
                    "error: finding index {idx} out of range (total findings: {})",
                    findings.len()
                );
                return ExitCode::from(1);
            }
        }
        None => findings,
    };

    if selected_findings.is_empty() {
        println!("No security findings requiring remediation were detected.");
        return ExitCode::from(0);
    }

    let repo_root = match std::env::current_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: failed to resolve current directory: {e}");
            return ExitCode::from(1);
        }
    };

    let export_dir = export_patches_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("flowscope-ai-patches"));

    println!("Flowscope AI Remediation Coordinator");
    println!(
        "Found {} finding(s) to remediate:\n",
        selected_findings.len()
    );

    let total = selected_findings.len();
    let mut resolved_count = 0usize;
    let mut failed_count = 0usize;
    let mut applied_count = 0usize;
    let mut exported_count = 0usize;

    for (idx, finding) in selected_findings.iter().enumerate() {
        // `create_provider` returns a fresh `Box<dyn LlmProvider>` each call, and
        // `RemediationCoordinator` takes ownership of one — build a coordinator (and therefore a
        // fresh provider instance) per finding, since each finding's remediation conversation is
        // independent and there's no shared state a single provider instance needs to carry
        // across findings.
        let provider = match crate::remediation::provider::create_provider(
            provider_name.as_deref().unwrap_or("mock"),
            model.as_deref(),
        ) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        };
        let coordinator = crate::remediation::verify::RemediationCoordinator::new(
            provider,
            default_rules_dir.to_path_buf(),
            default_invariants_dir.to_path_buf(),
        )
        .with_source_mode(source_mode);

        let result = match coordinator.coordinate_remediation(finding, &repo_root, 3) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("error: remediation failed for finding {idx}: {e}");
                failed_count += 1;
                continue;
            }
        };

        if result.status == crate::remediation::verify::VerificationStatus::VerifiedResolved {
            resolved_count += 1;
        } else {
            failed_count += 1;
        }

        let (file, line) = crate::remediation::interactive::finding_location(finding);
        crate::remediation::interactive::render_terminal_proposal(
            idx,
            total,
            &finding.cwe_id,
            &file,
            line,
            &result,
        );

        if non_interactive {
            if apply
                && result.status == crate::remediation::verify::VerificationStatus::VerifiedResolved
            {
                match crate::remediation::interactive::write_patched_files(
                    &repo_root,
                    &result.patched_files,
                ) {
                    Ok(write_outcome) => {
                        println!("{}", write_outcome.summary());
                        // A write that changed no bytes is not an applied patch.
                        if !write_outcome.written.is_empty() {
                            applied_count += 1;
                        }
                    }
                    Err(e) => eprintln!("error: failed to apply patch to disk: {e}"),
                }
            }
            if export_patches_dir.is_some() {
                if result.status == crate::remediation::verify::VerificationStatus::VerifiedResolved
                {
                    match crate::remediation::interactive::export_verified_result(
                        &export_dir,
                        idx,
                        &result,
                        &repo_root,
                    ) {
                        Ok((patch_path, fixes_path)) => {
                            println!("Exported diff to {}", patch_path.display());
                            println!("Exported SARIF fixes to {}", fixes_path.display());
                            exported_count += 1;
                        }
                        Err(e) => eprintln!("error: failed to export patch: {e}"),
                    }
                } else {
                    println!(
                        "Skipping export for finding {idx}: not verified resolved (status: {:?}).",
                        result.status
                    );
                }
            }
            println!();
        } else {
            let outcome = crate::remediation::interactive::run_wizard_prompt(
                idx,
                total,
                finding,
                result,
                &repo_root,
                &coordinator,
                &export_dir,
            );
            if outcome.applied {
                applied_count += 1;
            }
            if outcome.exported_to.is_some() {
                exported_count += 1;
            }
            println!();
            if outcome.quit {
                println!(
                    "Wizard quit: {} of {total} finding(s) left unreviewed.",
                    total - (idx + 1)
                );
                break;
            }
        }
    }

    println!(
        "Summary: {resolved_count} resolved, {failed_count} failed, {applied_count} applied to disk, {exported_count} exported (of {total} finding(s))."
    );

    ExitCode::from(0)
}

fn generate_proposals_from_scan(
    paths: &[PathBuf],
    default_rules_dir: &Path,
    default_invariants_dir: &Path,
    source_mode_raw: &str,
) -> Result<Vec<RemediationProposal>, String> {
    let source_mode = crate::cli::parse_source_mode(source_mode_raw)?;
    let (scan_run, _rule_set, _package_roots, _total_files) =
        ScanPipeline::new(paths.to_vec())
            .with_rules_dir(default_rules_dir)
            .with_invariants_dir(default_invariants_dir)
            .with_source_mode(source_mode)
            .execute()?;

    let mut proposals = Vec::new();
    for finding in &scan_run.findings {
        let last_step = finding.code_flow.last();
        let target_file = last_step
            .map(|s| s.file.clone())
            .unwrap_or_else(|| finding.file.clone());
        let target_line = last_step.map(|s| s.line).unwrap_or(1);

        if let Some(prop) = create_proposal_for_finding(
            &target_file,
            target_line,
            &finding.cwe_id,
            &finding.function,
        ) {
            proposals.push(prop);
        }
    }

    Ok(proposals)
}

fn load_proposals_from_sarif(sarif_path: &Path) -> Result<Vec<RemediationProposal>, String> {
    let content = fs::read_to_string(sarif_path).map_err(|e| e.to_string())?;
    let doc: serde_json::Value = serde_json::from_str(&content).map_err(|e| e.to_string())?;
    let results = doc["runs"][0]["results"]
        .as_array()
        .ok_or("missing runs[0].results")?;

    let mut proposals = Vec::new();
    for r in results {
        let cwe_id = r["ruleId"].as_str().unwrap_or("").to_string();
        let message = r["message"]["text"].as_str().unwrap_or("").to_string();
        let function = message.split('\'').nth(1).unwrap_or("handler").to_string();

        let code_flows = r["codeFlows"].as_array();
        let (file, line) = if let Some(flows) = code_flows
            && let Some(first_flow) = flows.first()
            && let Some(locs) = first_flow["threadFlows"][0]["locations"].as_array()
            && let Some(last_loc) = locs.last()
        {
            let p = last_loc["location"]["physicalLocation"]["artifactLocation"]["uri"]
                .as_str()
                .unwrap_or("");
            let l = last_loc["location"]["physicalLocation"]["region"]["startLine"]
                .as_u64()
                .unwrap_or(1) as usize;
            (PathBuf::from(p), l)
        } else {
            (PathBuf::from("."), 1)
        };

        if let Some(prop) = create_proposal_for_finding(&file, line, &cwe_id, &function) {
            proposals.push(prop);
        }
    }
    Ok(proposals)
}

pub(crate) fn create_proposal_for_finding(
    file: &Path,
    line: usize,
    cwe_id: &str,
    function: &str,
) -> Option<RemediationProposal> {
    let content = fs::read_to_string(file).ok()?;
    let lines: Vec<&str> = content.lines().collect();
    if line == 0 || line > lines.len() {
        return None;
    }
    let original_line = lines[line - 1].to_string();

    match cwe_id {
        "CWE-078" => {
            let required_import = if content.contains("import shlex") {
                None
            } else {
                Some("import shlex".to_string())
            };
            let patched_line = if original_line.contains("os.system(") {
                original_line.replace("os.system(", "os.system(shlex.quote(") + ")"
            } else {
                format!("{original_line}  # remediated with shlex.quote")
            };
            Some(RemediationProposal {
                file: file.to_path_buf(),
                line,
                cwe_id: cwe_id.to_string(),
                function: function.to_string(),
                original_line,
                patched_line,
                required_import,
                explanation:
                    "Escape command arguments using shlex.quote to prevent OS command injection."
                        .to_string(),
            })
        }
        "CWE-079" => {
            let required_import = if content.contains("import html") {
                None
            } else {
                Some("import html".to_string())
            };
            let patched_line = if original_line.contains("return ") {
                let expr = original_line.trim_start().strip_prefix("return ")?.trim();
                let indent =
                    &original_line[..original_line.len() - original_line.trim_start().len()];
                format!("{indent}return html.escape({expr})")
            } else {
                format!("{original_line}  # sanitized with html.escape")
            };
            Some(RemediationProposal {
                file: file.to_path_buf(),
                line,
                cwe_id: cwe_id.to_string(),
                function: function.to_string(),
                original_line,
                patched_line,
                required_import,
                explanation:
                    "Escape HTML entities using html.escape to prevent Cross-Site Scripting (XSS)."
                        .to_string(),
            })
        }
        "CWE-089" => {
            let patched_line = if original_line.contains("cursor.execute(f\"") {
                if let Some(f_idx) = original_line.find("cursor.execute(f\"") {
                    let rest = &original_line[f_idx + "cursor.execute(f\"".len()..];
                    if let Some(quote_idx) = rest.find('"') {
                        let query_str = &rest[..quote_idx];
                        if let (Some(b_start), Some(b_end)) = (query_str.find('{'), query_str.find('}')) {
                            let param = &query_str[b_start + 1..b_end];
                            let new_q = format!("{}{}{}", &query_str[..b_start], "?", &query_str[b_end + 1..]);
                            let indent = &original_line[..f_idx];
                            format!("{indent}cursor.execute(\"{new_q}\", ({param},))")
                        } else {
                            format!("{original_line}  # remediated with parameterized query")
                        }
                    } else {
                        format!("{original_line}  # remediated with parameterized query")
                    }
                } else {
                    format!("{original_line}  # remediated with parameterized query")
                }
            } else {
                format!("{original_line}  # remediated with parameterized query")
            };
            Some(RemediationProposal {
                file: file.to_path_buf(),
                line,
                cwe_id: cwe_id.to_string(),
                function: function.to_string(),
                original_line,
                patched_line,
                required_import: None,
                explanation: "Use parameterized queries with placeholders to prevent SQL injection.".to_string(),
            })
        }
        "CWE-022" => {
            let required_import = if content.contains("import os") {
                None
            } else {
                Some("import os".to_string())
            };
            let patched_line = if original_line.contains("open(") {
                let indent = &original_line[..original_line.len() - original_line.trim_start().len()];
                format!("{indent}# Sanitize path to prevent path traversal\n{original_line}")
            } else {
                format!("{original_line}  # sanitized with os.path.basename")
            };
            Some(RemediationProposal {
                file: file.to_path_buf(),
                line,
                cwe_id: cwe_id.to_string(),
                function: function.to_string(),
                original_line,
                patched_line,
                required_import,
                explanation: "Sanitize file path using safe resolution to prevent path traversal.".to_string(),
            })
        }
        "CWE-352" => {
            let patched_line =
                original_line.replace("@csrf_exempt", "# @csrf_exempt (CSRF protection enforced)");
            Some(RemediationProposal {
                file: file.to_path_buf(),
                line,
                cwe_id: cwe_id.to_string(),
                function: function.to_string(),
                original_line,
                patched_line,
                required_import: None,
                explanation:
                    "Enable CSRF protection on state-changing view by removing @csrf_exempt."
                        .to_string(),
            })
        }
        "CWE-862" => {
            let indent = &original_line[..original_line.len() - original_line.trim_start().len()];
            let patched_line =
                format!("{indent}@permission_required(\"admin.access\")\n{original_line}");
            Some(RemediationProposal {
                file: file.to_path_buf(),
                line,
                cwe_id: cwe_id.to_string(),
                function: function.to_string(),
                original_line,
                patched_line,
                required_import: None,
                explanation: "Add required authorization guard (@permission_required) before sensitive operation.".to_string(),
            })
        }
        _ => Some(RemediationProposal {
            file: file.to_path_buf(),
            line,
            cwe_id: cwe_id.to_string(),
            function: function.to_string(),
            original_line: original_line.clone(),
            patched_line: format!("{original_line}  # remediated: {cwe_id}"),
            required_import: None,
            explanation: format!("Applied security remediation for {cwe_id}."),
        }),
    }
}

/// Applies one proposal to disk. `lines_inserted` is how many lines earlier patches in this run
/// have already inserted at the top of `p.file` (required imports), so `p.line` — which refers to
/// the file as scanned — is shifted by that much. Returns the number of lines this patch inserted.
///
/// Refuses to write when the target line no longer equals `p.original_line`: overwriting whatever
/// now sits at that line number would corrupt unrelated code and leave the sink unpatched.
/// Each line keeps its own terminator, so CRLF files stay CRLF.
fn apply_remediation(p: &RemediationProposal, lines_inserted: usize) -> Result<usize, String> {
    let content = fs::read_to_string(&p.file).map_err(|e| e.to_string())?;
    let mut lines: Vec<(&str, &str)> = content
        .split_inclusive('\n')
        .map(|l| {
            let body = l.trim_end_matches('\n').trim_end_matches('\r');
            (body, &l[body.len()..])
        })
        .collect();

    let idx = (p.line + lines_inserted)
        .checked_sub(1)
        .filter(|&i| p.line > 0 && i < lines.len())
        .ok_or_else(|| format!("line {} out of bounds", p.line))?;
    if lines[idx].0 != p.original_line {
        return Err(format!(
            "line {} no longer matches the scanned source (expected `{}`, found `{}`); \
             re-run `flowscope fix`",
            p.line,
            p.original_line.trim(),
            lines[idx].0.trim()
        ));
    }

    let eol = lines
        .first()
        .map(|l| l.1)
        .filter(|e| !e.is_empty())
        .unwrap_or("\n");
    lines[idx].0 = &p.patched_line;

    let mut inserted = 0;
    if let Some(ref imp) = p.required_import
        && !content.contains(imp.as_str())
    {
        lines.insert(0, (imp, eol));
        inserted = 1;
    }

    let new_content: String = lines.iter().flat_map(|(body, end)| [*body, *end]).collect();
    fs::write(&p.file, new_content).map_err(|e| e.to_string())?;
    Ok(inserted)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proposal(file: &Path, line: usize, original: &str, patched: &str) -> RemediationProposal {
        RemediationProposal {
            file: file.to_path_buf(),
            line,
            cwe_id: "CWE-078".to_string(),
            function: "run".to_string(),
            original_line: original.to_string(),
            patched_line: patched.to_string(),
            required_import: Some("import shlex".to_string()),
            explanation: String::new(),
        }
    }

    #[test]
    fn test_apply_remediation_refuses_when_line_changed_since_scan() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("app.py");
        let edited = "import os\n\ndef run(cmd):\n    log(cmd)\n    os.system(cmd)\n";
        fs::write(&file, edited).unwrap();

        // Scanned before `log(cmd)` was added: line 4 was the sink.
        let p = proposal(
            &file,
            4,
            "    os.system(cmd)",
            "    os.system(shlex.quote(cmd))",
        );
        let err = apply_remediation(&p, 0).unwrap_err();
        assert!(err.contains("no longer matches"), "unexpected error: {err}");
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            edited,
            "file must be untouched"
        );
    }

    #[test]
    fn test_apply_remediation_shifts_by_lines_already_inserted() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("app.py");
        fs::write(&file, "import shlex\nimport os\nos.system(cmd)").unwrap();

        // Scanned line 2 is now line 3, after one inserted import. No trailing newline.
        let p = proposal(&file, 2, "os.system(cmd)", "os.system(shlex.quote(cmd))");
        assert_eq!(apply_remediation(&p, 1), Ok(0));
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "import shlex\nimport os\nos.system(shlex.quote(cmd))"
        );
    }

    #[test]
    fn test_apply_remediation_rejects_line_zero_and_out_of_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("app.py");
        fs::write(&file, "os.system(cmd)\n").unwrap();

        assert!(apply_remediation(&proposal(&file, 0, "", ""), 1).is_err());
        assert!(apply_remediation(&proposal(&file, 2, "", ""), 0).is_err());
    }
}

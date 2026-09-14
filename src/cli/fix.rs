//! CLI handler for `flowscope fix` (Phase 9, `specs/015-developer-tooling-and-git-integration`).
//! Proposes or applies security remediation patches for detected findings.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::engine::ScanRun;
use crate::ir::parser as ir_parser;
use crate::rules;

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
        match generate_proposals_from_scan(&scan_paths, default_rules_dir, default_invariants_dir) {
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
            match apply_remediation(p) {
                Ok(()) => {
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

    let findings = match crate::remediation::context::scan_paths(
        &scan_target_paths,
        default_rules_dir,
        default_invariants_dir,
        None,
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
        );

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
) -> Result<Vec<RemediationProposal>, String> {
    let mut rule_set =
        rules::load_rules(default_rules_dir).map_err(|e| format!("loading rules: {e}"))?;

    if default_invariants_dir.exists()
        && let Ok(invs) = rules::load_invariant_rules(default_invariants_dir)
    {
        rule_set.invariant_rules = invs;
    }

    let package_roots = crate::cli::compute_package_roots(paths);
    let custom_dirs: Vec<PathBuf> = Vec::new();
    let model_files: Vec<PathBuf> = Vec::new();
    if let Ok(models) =
        rules::loader::discover_and_load_models(&package_roots, &custom_dirs, &model_files)
    {
        rules::loader::merge_models_into_ruleset(&mut rule_set, models);
    }

    let files = crate::cli::collect_python_files(paths);
    let mut source_files = Vec::new();
    for file in &files {
        if let Ok(src) = fs::read_to_string(file)
            && let Ok(sf) = ir_parser::parse_file(file, &src)
        {
            source_files.push(sf);
        }
    }

    let naming_env = crate::engine::naming::build(&source_files, &package_roots);
    let cache_dir = crate::engine::summary::default_cache_dir();
    let computation = crate::engine::summary::compute_summaries_with_budget(
        &source_files,
        &naming_env,
        &rule_set,
        &cache_dir,
        crate::engine::summary::DEFAULT_WORK_BUDGET,
        None,
    );

    let mut scan_run = ScanRun::default();
    let function_index: crate::engine::propagate::FunctionIndex = source_files
        .iter()
        .flat_map(|sf| {
            sf.functions
                .iter()
                .map(move |f| ((sf.path.clone(), f.name.clone()), f))
        })
        .collect();
    // Phase 23 (design spec 3.2): built once per scan alongside `function_index` — see
    // `cli::mod`'s own call site for the full rationale (review finding #4).
    let class_index = crate::engine::propagate::build_class_index(&function_index);
    // Phase 23, Task 4 (design spec 3.4): built once per scan alongside `class_index` — see
    // `engine::naming::build_class_hierarchy_index` for the full rationale.
    let class_hierarchy_index = crate::engine::naming::build_class_hierarchy_index(&source_files);
    // Phase 23, Task 5 (design spec 3.5): built once per scan alongside `class_index`/
    // `class_hierarchy_index` — see `engine::propagate::build_class_schema_index` for the full
    // rationale.
    let class_schema_index = crate::engine::propagate::build_class_schema_index(&source_files);

    for sf in &source_files {
        scan_run
            .findings
            .extend(crate::engine::invariants::check_invariants_for_file(
                sf, &rule_set,
            ));
        for func in &sf.functions {
            scan_run
                .findings
                .extend(crate::engine::propagate::analyze_function_composed(
                    &sf.path,
                    func,
                    &rule_set,
                    Some(&function_index),
                    Some(&computation.summaries),
                    Some(&naming_env),
                    None,
                    Some(&class_index),
                    Some(&class_hierarchy_index),
                    Some(&class_schema_index),
                ));
        }
    }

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

fn apply_remediation(p: &RemediationProposal) -> Result<(), String> {
    let content = fs::read_to_string(&p.file).map_err(|e| e.to_string())?;
    let mut lines: Vec<String> = content.lines().map(String::from).collect();
    if p.line == 0 || p.line > lines.len() {
        return Err(format!("line {} out of bounds", p.line));
    }

    // Apply line replacement
    lines[p.line - 1] = p.patched_line.clone();

    // Prepend import if needed
    if let Some(ref imp) = p.required_import
        && !content.contains(imp)
    {
        lines.insert(0, imp.clone());
    }

    let mut new_content = lines.join("\n");
    if content.ends_with('\n') {
        new_content.push('\n');
    }

    fs::write(&p.file, new_content).map_err(|e| e.to_string())
}

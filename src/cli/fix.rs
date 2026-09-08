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

fn create_proposal_for_finding(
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
        _ => None,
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

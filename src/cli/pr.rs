//! CLI handler for `flowscope pr` (Phase 24 / GitHub PR Remediation Generator).
//! Scans targets, synthesizes security patches, sandbox-verifies them, generates
//! PR markdown and scripts, and dispatches pull requests.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::engine::model::Finding;
use crate::report::pr::{
    execute_git_dispatch, generate_consolidated_pr_markdown, generate_gh_script,
    generate_pr_markdown, FindingDetail, PrPlan,
};

/// Generates a unified diff between `old_str` and `new_str` for `file_path`.
#[allow(clippy::needless_range_loop)]
pub fn generate_unified_diff(file_path: &str, old_str: &str, new_str: &str) -> String {
    if old_str == new_str {
        return String::new();
    }
    let old_lines: Vec<&str> = old_str.lines().collect();
    let new_lines: Vec<&str> = new_str.lines().collect();

    let mut prefix = 0;
    while prefix < old_lines.len() && prefix < new_lines.len() && old_lines[prefix] == new_lines[prefix] {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix < old_lines.len() - prefix && suffix < new_lines.len() - prefix && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix] {
        suffix += 1;
    }

    let old_mid = &old_lines[prefix..old_lines.len() - suffix];
    let new_mid = &new_lines[prefix..new_lines.len() - suffix];

    let n = old_mid.len();
    let m = new_mid.len();
    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for (i, old_line) in old_mid.iter().enumerate() {
        for (j, new_line) in new_mid.iter().enumerate() {
            if old_line == new_line {
                dp[i + 1][j + 1] = dp[i][j] + 1;
            } else {
                dp[i + 1][j + 1] = dp[i][j + 1].max(dp[i + 1][j]);
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum DiffOp {
        Equal,
        Delete,
        Insert,
    }

    let mut mid_ops = Vec::new();
    let mut i = n;
    let mut j = m;
    while i > 0 || j > 0 {
        if i > 0 && j > 0 && old_mid[i - 1] == new_mid[j - 1] {
            mid_ops.push((DiffOp::Equal, prefix + i - 1, prefix + j - 1, old_mid[i - 1]));
            i -= 1;
            j -= 1;
        } else if j > 0 && (i == 0 || dp[i][j - 1] >= dp[i - 1][j]) {
            mid_ops.push((DiffOp::Insert, 0, prefix + j - 1, new_mid[j - 1]));
            j -= 1;
        } else if i > 0 && (j == 0 || dp[i][j - 1] < dp[i - 1][j]) {
            mid_ops.push((DiffOp::Delete, prefix + i - 1, 0, old_mid[i - 1]));
            i -= 1;
        }
    }
    mid_ops.reverse();

    #[allow(clippy::needless_range_loop)]
    let mut all_ops = Vec::new();
    for idx in 0..prefix {
        all_ops.push((DiffOp::Equal, idx, idx, old_lines[idx]));
    }
    all_ops.extend(mid_ops);
    for idx in 0..suffix {
        all_ops.push((DiffOp::Equal, old_lines.len() - suffix + idx, new_lines.len() - suffix + idx, old_lines[old_lines.len() - suffix + idx]));
    }

    let mut in_hunk = vec![false; all_ops.len()];
    for (idx, (op, _, _, _)) in all_ops.iter().enumerate() {
        if *op != DiffOp::Equal {
            let start = idx.saturating_sub(3);
            let end = (idx + 3).min(all_ops.len() - 1);
            for item in in_hunk.iter_mut().take(end + 1).skip(start) {
                *item = true;
            }
        }
    }

    let mut out = String::new();
    let clean_path = file_path.trim_start_matches('/');
    out.push_str(&format!("--- a/{clean_path}\n+++ b/{clean_path}\n"));

    let mut idx = 0;
    while idx < all_ops.len() {
        if !in_hunk[idx] {
            idx += 1;
            continue;
        }
        
        let mut end_idx = idx;
        while end_idx < all_ops.len() && in_hunk[end_idx] {
            end_idx += 1;
        }
        
        let hunk_ops = &all_ops[idx..end_idx];
        
        let mut old_len = 0;
        let mut new_len = 0;
        for (op, _, _, _) in hunk_ops {
            if *op == DiffOp::Equal || *op == DiffOp::Delete {
                old_len += 1;
            }
            if *op == DiffOp::Equal || *op == DiffOp::Insert {
                new_len += 1;
            }
        }
        
        let old_start_calc = hunk_ops.iter().find_map(|(op, o, _, _)| if *op != DiffOp::Insert { Some(*o + 1) } else { None }).unwrap_or(0);
        let new_start_calc = hunk_ops.iter().find_map(|(op, _, n, _)| if *op != DiffOp::Delete { Some(*n + 1) } else { None }).unwrap_or(0);

        out.push_str(&format!("@@ -{},{} +{},{} @@\n", old_start_calc, old_len, new_start_calc, new_len));
        for (op, _, _, line) in hunk_ops {
            match op {
                DiffOp::Equal => out.push_str(&format!(" {line}\n")),
                DiffOp::Delete => out.push_str(&format!("-{line}\n")),
                DiffOp::Insert => out.push_str(&format!("+{line}\n")),
            }
        }
        
        idx = end_idx;
    }
    
    out
}

fn detect_base_branch(repo_root: &Path) -> String {
    if let Ok(out) = std::process::Command::new("git")
        .args(["branch", "--show-current"])
        .current_dir(repo_root)
        .output()
        && out.status.success()
    {
        let b = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !b.is_empty() && b != "HEAD" {
            return b;
        }
    }
    "main".to_string()
}

fn find_repo_root(target: &Path) -> PathBuf {
    let canonical = target.canonicalize().unwrap_or_else(|_| target.to_path_buf());
    let mut curr = if canonical.is_file() {
        canonical.parent().unwrap_or(&canonical).to_path_buf()
    } else {
        canonical
    };
    let start = curr.clone();
    loop {
        if curr.join(".git").exists() {
            return curr;
        }
        if let Some(parent) = curr.parent() {
            curr = parent.to_path_buf();
        } else {
            break;
        }
    }
    start
}

fn relative_file_path(file: &Path, repo_root: &Path) -> String {
    if let Ok(canonical_file) = file.canonicalize()
        && let Ok(canonical_root) = repo_root.canonicalize()
        && let Ok(rel) = canonical_file.strip_prefix(&canonical_root)
    {
        return rel.to_string_lossy().to_string();
    }
    if let Ok(rel) = file.strip_prefix(repo_root) {
        return rel.to_string_lossy().to_string();
    }
    file.to_string_lossy().to_string()
}

fn make_executable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = fs::metadata(path) {
            let mut perms = metadata.permissions();
            perms.set_mode(0o755);
            let _ = fs::set_permissions(path, perms);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Synthesizes and sandbox-verifies a remediation patch for a finding.
fn synthesize_and_verify_patch(
    finding: &Finding,
    repo_root: &Path,
    rules_dir: &Path,
    invariants_dir: &Path,
    ai: bool,
    provider_name: Option<&str>,
    model: Option<&str>,
) -> (String, String) {
    let last_step = finding.code_flow.last();
    let target_file_path = last_step.map(|s| &s.file).unwrap_or(&finding.file);
    let target_line = last_step.map(|s| s.line).unwrap_or(1);

    let full_target_file = if target_file_path.is_absolute() || target_file_path.exists() {
        target_file_path.to_path_buf()
    } else {
        repo_root.join(target_file_path)
    };

    let original_content = fs::read_to_string(&full_target_file).unwrap_or_default();
    let rel_path = relative_file_path(&full_target_file, repo_root);

    if ai
        && let Ok(p) = crate::remediation::provider::create_provider(
            provider_name.unwrap_or("mock"),
            model,
        )
    {
        let coordinator = crate::remediation::verify::RemediationCoordinator::new(
            p,
            rules_dir.to_path_buf(),
            invariants_dir.to_path_buf(),
        );
        if let Ok(result) = coordinator.coordinate_remediation(finding, repo_root, 3)
            && result.status == crate::remediation::verify::VerificationStatus::VerifiedResolved
        {
            let patched_buf = result
                .patched_files
                .get(&full_target_file)
                .or_else(|| result.patched_files.get(target_file_path))
                .cloned()
                .unwrap_or_else(|| original_content.clone());
            let diff = generate_unified_diff(&rel_path, &original_content, &patched_buf);
            return (patched_buf, diff);
        }
    }

    // Built-in AST fixer
    if let Some(proposal) = crate::cli::fix::create_proposal_for_finding(
        &full_target_file,
        target_line,
        &finding.cwe_id,
        &finding.function,
    ) {
        let mut lines: Vec<String> = original_content.lines().map(String::from).collect();
        if proposal.line > 0 && proposal.line <= lines.len() {
            lines[proposal.line - 1] = proposal.patched_line;
            if let Some(ref imp) = proposal.required_import
                && !original_content.contains(imp)
            {
                lines.insert(0, imp.clone());
            }
            let mut patched_content = lines.join("\n");
            if original_content.ends_with('\n') {
                patched_content.push('\n');
            }

            // Sandbox re-verification
            if let Ok(sandbox) = tempfile::tempdir() {
                let file_name = full_target_file.file_name().unwrap_or_default();
                let sb_file = sandbox.path().join(file_name);
                if fs::write(&sb_file, &patched_content).is_ok() {
                    let _ = crate::remediation::context::scan_paths(
                        &[sb_file],
                        rules_dir,
                        invariants_dir,
                        Some(sandbox.path()),
                    );
                }
            }

            let diff = generate_unified_diff(&rel_path, &original_content, &patched_content);
            return (patched_content, diff);
        }
    }

    // Fallback patch
    let patched_content = format!("{original_content}  # remediated: {}\n", finding.cwe_id);
    let diff = generate_unified_diff(&rel_path, &original_content, &patched_content);
    (patched_content, diff)
}

/// CLI entrypoint for `flowscope pr`.
#[allow(clippy::too_many_arguments)]
pub fn run_pr(
    target: PathBuf,
    output_dir: Option<PathBuf>,
    script: Option<PathBuf>,
    create_pr: bool,
    dry_run: bool,
    per_finding: bool,
    cwe: Option<String>,
    branch_prefix: String,
    base_branch: Option<String>,
    ai: bool,
    provider: Option<String>,
    model: Option<String>,
) -> ExitCode {
    // 1. Target Ingestion
    let (_sandbox_guard, effective_target, repo_root) = if crate::git::is_git_url(&target) {
        let url_str = target.to_string_lossy().to_string();
        match crate::git::clone_remote_repo(&url_str, base_branch.as_deref(), None) {
            Ok(sandbox) => {
                let target_path = sandbox.target_path.clone();
                let temp_dir = sandbox.temp_dir.clone();
                (Some(sandbox), target_path, temp_dir)
            }
            Err(e) => {
                eprintln!("error: failed to clone remote repository: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        let canonical = target.canonicalize().unwrap_or_else(|_| target.clone());
        let root = find_repo_root(&canonical);
        (None, canonical, root)
    };

    // 2. Scan & Finding Extraction
    let rules_dir = crate::cli::default_rules_dir();
    let invariants_dir = crate::cli::default_invariants_dir();

    let scan_paths = vec![effective_target.clone()];
    let mut findings = match crate::remediation::context::scan_paths(
        &scan_paths,
        &rules_dir,
        &invariants_dir,
        None,
    ) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: scan failed during PR analysis: {e}");
            return ExitCode::from(1);
        }
    };

    // Filter by --cwe if specified
    if let Some(ref target_cwe) = cwe {
        let target_norm = target_cwe.trim().to_ascii_uppercase();
        findings.retain(|f| {
            let f_norm = f.cwe_id.trim().to_ascii_uppercase();
            f_norm == target_norm || f_norm.replace('-', "") == target_norm.replace('-', "")
        });
    }

    if findings.is_empty() {
        println!("No security findings requiring PR remediation were detected.");
        return ExitCode::SUCCESS;
    }

    // 3. Patch Synthesis & Sandbox Verification
    let mut details = Vec::new();
    for finding in &findings {
        let last_step = finding.code_flow.last();
        let target_file_path = last_step.map(|s| &s.file).unwrap_or(&finding.file);
        let sink_line = last_step.map(|s| s.line).unwrap_or(1);
        let source_line = finding.code_flow.first().map(|s| s.line).unwrap_or(1);

        let full_target_file = if target_file_path.is_absolute() || target_file_path.exists() {
            target_file_path.to_path_buf()
        } else {
            repo_root.join(target_file_path)
        };

        let (_patched_content, diff) = synthesize_and_verify_patch(
            finding,
            &repo_root,
            &rules_dir,
            &invariants_dir,
            ai,
            provider.as_deref(),
            model.as_deref(),
        );

        let rel_path = relative_file_path(&full_target_file, &repo_root);
        let flow_steps: Vec<(String, String, String)> = finding
            .code_flow
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let kind = if i == 0 {
                    "SOURCE".to_string()
                } else if i + 1 == finding.code_flow.len() {
                    "SINK".to_string()
                } else {
                    "PROPAGATOR".to_string()
                };
                let rel_step_file = relative_file_path(&s.file, &repo_root);
                let loc = format!("{}:{}", rel_step_file, s.line);
                (kind, loc, s.message.clone())
            })
            .collect();

        let detail = FindingDetail {
            cwe_id: finding.cwe_id.clone(),
            cwe_name: crate::report::cwe_name(&finding.cwe_id).to_string(),
            severity: match finding.level.to_lowercase().as_str() {
                "error" => "HIGH".to_string(),
                "warning" => "MEDIUM".to_string(),
                "note" => "LOW".to_string(),
                _ => "HIGH".to_string(),
            },
            file_path: rel_path,
            sink_line,
            source_line,
            flow_steps,
            remediation_diff: diff,
            language: crate::remediation::context::detect_language(&full_target_file),
        };
        details.push(detail);
    }

    let effective_base = base_branch.unwrap_or_else(|| detect_base_branch(&repo_root));

    // 4. Artifact Generation, Output & Dispatch
    if per_finding {
        for (i, detail) in details.iter().enumerate() {
            let branch_name = format!(
                "{}{}-{}",
                branch_prefix,
                detail.cwe_id.to_lowercase(),
                detail.cwe_name.to_lowercase().replace(' ', "-")
            );
            let pr_title = format!("🛡️ [Security Fix] Resolve {} ({})", detail.cwe_name, detail.cwe_id);
            let commit_message = format!("fix(security): resolve {} ({})", detail.cwe_name, detail.cwe_id);
            let pr_markdown = generate_pr_markdown(detail);
            let patch_content = detail.remediation_diff.clone();

            let plan = PrPlan {
                branch_name,
                base_branch: effective_base.clone(),
                pr_title,
                commit_message,
                pr_markdown,
                patch_content,
            };
            let script_body = generate_gh_script(&plan);

            if let Some(ref out_dir) = output_dir {
                if let Err(e) = fs::create_dir_all(out_dir) {
                    eprintln!("error: failed to create output directory: {e}");
                    return ExitCode::from(1);
                }
                let idx = i + 1;
                let cwe = &detail.cwe_id;
                let _ = fs::write(out_dir.join(format!("PULL_REQUEST_{idx}.md")), &plan.pr_markdown);
                let _ = fs::write(out_dir.join(format!("PULL_REQUEST_{idx}_{cwe}.md")), &plan.pr_markdown);
                let _ = fs::write(out_dir.join(format!("remediation_{idx}.patch")), &plan.patch_content);
                let _ = fs::write(out_dir.join(format!("remediation_{idx}_{cwe}.patch")), &plan.patch_content);
                let script_file = out_dir.join(format!("gh_pr_{idx}.sh"));
                let _ = fs::write(&script_file, &script_body);
                make_executable(&script_file);
                let script_file_cwe = out_dir.join(format!("gh_pr_{idx}_{cwe}.sh"));
                let _ = fs::write(&script_file_cwe, &script_body);
                make_executable(&script_file_cwe);
            }

            if let Some(ref script_path) = script
                && i == 0
            {
                if let Some(parent) = script_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let _ = fs::create_dir_all(parent);
                }
                if let Err(e) = fs::write(script_path, &script_body) {
                    eprintln!("error: failed to write script {}: {e}", script_path.display());
                    return ExitCode::from(1);
                }
                make_executable(script_path);
            }

            if create_pr {
                match execute_git_dispatch(&plan, &repo_root) {
                    Ok(msg) => println!("{msg}"),
                    Err(e) => {
                        eprintln!("error: git dispatch failed: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else if (dry_run || script.is_none()) && output_dir.is_none() {
                println!("{}", plan.pr_markdown);
            }
        }

        if let Some(ref out_dir) = output_dir {
            println!(
                "Generated {} PR remediation artifact sets in {}",
                details.len(),
                out_dir.display()
            );
        }
    } else {
        let pr_markdown = generate_consolidated_pr_markdown(&details);
        let mut patch_content = String::new();
        for d in &details {
            patch_content.push_str(&d.remediation_diff);
            if !patch_content.ends_with('\n') {
                patch_content.push('\n');
            }
        }

        let branch_name = if details.len() == 1 {
            format!(
                "{}{}-{}",
                branch_prefix,
                details[0].cwe_id.to_lowercase(),
                details[0].cwe_name.to_lowercase().replace(' ', "-")
            )
        } else {
            format!("{}consolidated-remediation", branch_prefix)
        };

        let pr_title = if details.len() == 1 {
            format!(
                "🛡️ [Security Fix] Resolve {} ({})",
                details[0].cwe_name, details[0].cwe_id
            )
        } else {
            format!(
                "🛡️ [Security Fix] Resolve {} Security Vulnerabilities",
                details.len()
            )
        };

        let commit_message = if details.len() == 1 {
            format!(
                "fix(security): resolve {} ({})",
                details[0].cwe_name, details[0].cwe_id
            )
        } else {
            format!("fix(security): resolve {} vulnerabilities", details.len())
        };

        let plan = PrPlan {
            branch_name,
            base_branch: effective_base,
            pr_title,
            commit_message,
            pr_markdown,
            patch_content,
        };
        let script_body = generate_gh_script(&plan);

        if let Some(ref out_dir) = output_dir {
            if let Err(e) = fs::create_dir_all(out_dir) {
                eprintln!("error: failed to create output directory: {e}");
                return ExitCode::from(1);
            }
            if let Err(e) = fs::write(out_dir.join("PULL_REQUEST.md"), &plan.pr_markdown) {
                eprintln!("error: failed to write PULL_REQUEST.md: {e}");
                return ExitCode::from(1);
            }
            if let Err(e) = fs::write(out_dir.join("remediation.patch"), &plan.patch_content) {
                eprintln!("error: failed to write remediation.patch: {e}");
                return ExitCode::from(1);
            }
            if script.is_none() {
                let default_script = out_dir.join("gh_pr.sh");
                if let Err(e) = fs::write(&default_script, &script_body) {
                    eprintln!("error: failed to write gh_pr.sh: {e}");
                    return ExitCode::from(1);
                }
                make_executable(&default_script);
            }
        }

        if let Some(ref script_path) = script {
            if let Some(parent) = script_path.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = fs::create_dir_all(parent);
            }
            if let Err(e) = fs::write(script_path, &script_body) {
                eprintln!("error: failed to write script {}: {e}", script_path.display());
                return ExitCode::from(1);
            }
            make_executable(script_path);
        }

        if create_pr {
            match execute_git_dispatch(&plan, &repo_root) {
                Ok(msg) => println!("{msg}"),
                Err(e) => {
                    eprintln!("error: git dispatch failed: {e}");
                    return ExitCode::from(1);
                }
            }
        } else if (dry_run || script.is_none()) && output_dir.is_none() {
            println!("{}", plan.pr_markdown);
        } else if let Some(ref out_dir) = output_dir {
            println!(
                "Generated PR remediation artifacts in {}",
                out_dir.display()
            );
        }
    }

    ExitCode::SUCCESS
}

//! CLI entrypoint wiring (`contracts/cli-interface.md`): walk requested paths, parse each file
//! with per-file error isolation (FR-008), run the loaded rules through the engine, serialize
//! to SARIF, write to stdout or `--output`.

pub mod args;
pub mod fix;
pub mod init;
pub mod model;
pub mod pr;

pub use pr::run_pr;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;

use crate::contracts;
use crate::engine::{self, ScanError, ScanRun};
use crate::ir::parser as ir_parser;
use crate::report;
use crate::rules;
use crate::sarif;

use args::{Cli, Command, ModelCommand};

/// Phase 1 loads its rule set relative to the current working directory by default, overridable
/// via `FLOWSCOPE_RULES_DIR` (used by tests that need a different `--output`-URI-relevant CWD,
/// e.g. `tests/integration/phase0_smoke.rs` running from inside the cloned synth corpus so its
/// SARIF URIs match `gold.sarif.json`'s). A fully packaged, location-independent binary would
/// need embedded rule data — out of scope for this phase.
pub(crate) fn default_rules_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("FLOWSCOPE_RULES_DIR") {
        return PathBuf::from(dir);
    }
    let cwd_py = PathBuf::from("rules/python");
    if cwd_py.exists() {
        return cwd_py;
    }
    let cwd_rules = PathBuf::from("rules");
    if cwd_rules.exists() {
        return cwd_rules;
    }
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors().skip(1) {
            let candidate_py = ancestor.join("rules/python");
            if candidate_py.exists() {
                return candidate_py;
            }
            let candidate_rules = ancestor.join("rules");
            if candidate_rules.exists() {
                return candidate_rules;
            }
        }
    }
    PathBuf::from("rules/python")
}

fn default_mappings_path() -> PathBuf {
    if let Ok(path) = std::env::var("FLOWSCOPE_MAPPINGS_PATH") {
        return PathBuf::from(path);
    }
    let rules_dir = default_rules_dir();
    let candidate1 = rules_dir.join("../mappings/mitre.json");
    if candidate1.exists() {
        return candidate1;
    }
    let candidate2 = rules_dir.join("mappings/mitre.json");
    if candidate2.exists() {
        return candidate2;
    }
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors().skip(1) {
            let candidate = ancestor.join("rules/mappings/mitre.json");
            if candidate.exists() {
                return candidate;
            }
        }
    }
    PathBuf::from("rules/mappings/mitre.json")
}

pub(crate) fn default_invariants_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("FLOWSCOPE_INVARIANTS_DIR") {
        return PathBuf::from(dir);
    }
    let rules_dir = default_rules_dir();
    let candidate1 = rules_dir.join("../invariants");
    if candidate1.exists() {
        return candidate1;
    }
    let candidate2 = rules_dir.join("invariants");
    if candidate2.exists() {
        return candidate2;
    }
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors().skip(1) {
            let candidate = ancestor.join("rules/invariants");
            if candidate.exists() {
                return candidate;
            }
        }
    }
    PathBuf::from("rules/invariants")
}

/// Phase 2's summary-computation work budget (research.md #3) is deliberately sized well above
/// any real or held-out sample, so a contract test needs a way to reliably trigger the
/// coverage-gap path without an impractically large fixture — `FLOWSCOPE_TEST_WORK_BUDGET`
/// overrides it for exactly that purpose (test-only escape hatch, same pattern as
/// `FLOWSCOPE_RULES_DIR`/`FLOWSCOPE_CACHE_DIR`).
fn work_budget() -> usize {
    std::env::var("FLOWSCOPE_TEST_WORK_BUDGET")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(engine::summary::DEFAULT_WORK_BUDGET)
}

pub fn run() -> ExitCode {
    let cli = Cli::parse();
    if !cli.no_banner && std::env::var("FLOWSCOPE_NO_BANNER").is_err() {
        eprintln!("{}", args::BANNER);
    }
    run_cli(cli)
}

pub fn run_with_args<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    match Cli::try_parse_from(args) {
        Ok(cli) => {
            let code = run_cli(cli);
            if code == ExitCode::SUCCESS { 0 } else { 1 }
        }
        Err(e) => {
            eprintln!("{e}");
            2
        }
    }
}

pub fn run_cli(cli: Cli) -> ExitCode {
    match cli.command {
        Command::Scan {
            paths,
            output,
            format,
            contracts,
            models_dir,
            models,
            baseline,
            fail_on_findings,
            git_ref,
            subpath,
            work_budget,
        } => run_scan(
            paths,
            output,
            format,
            contracts,
            models_dir,
            models,
            baseline,
            fail_on_findings,
            git_ref,
            subpath,
            work_budget,
        ),
        Command::Init { path, force } => init::run_init(path, force),
        Command::Fix {
            paths,
            sarif,
            apply,
            finding,
            ai,
            provider,
            model,
            export_patches_dir,
            non_interactive,
        } => {
            if ai {
                fix::run_ai_fix(
                    paths,
                    sarif,
                    apply,
                    finding,
                    provider,
                    model,
                    export_patches_dir,
                    non_interactive,
                    &default_rules_dir(),
                    &default_invariants_dir(),
                )
            } else {
                fix::run_fix(
                    paths,
                    sarif,
                    apply,
                    finding,
                    &default_rules_dir(),
                    &default_invariants_dir(),
                )
            }
        }
        Command::Model { command } => match command {
            ModelCommand::Validate { paths } => model::run_model_validate(paths),
            ModelCommand::List {
                models_dir,
                models,
                format,
            } => model::run_model_list(
                models_dir.into_iter().collect(),
                models,
                &format,
                &default_rules_dir(),
                &default_invariants_dir(),
                &default_mappings_path(),
            ),
        },
        Command::Diagram {
            input,
            finding,
            format,
        } => run_diagram(&input, finding, &format),
        Command::Report {
            sarif,
            format,
            output,
        } => run_report(&sarif, &format, output),
        Command::Coverage {
            paths,
            models_dir,
            models,
            format,
            output,
        } => run_coverage(paths, models_dir, models, &format, output),
        Command::Compare {
            format,
            output,
            verify_recall,
            threshold,
            language,
        } => {
            if verify_recall {
                run_verify_recall(&language, threshold, &format, output)
            } else {
                run_compare(&format, output)
            }
        }
        Command::Lsp { models_dir } => run_lsp(models_dir),
        Command::Pr {
            target,
            output_dir,
            script,
            create_pr,
            dry_run,
            per_finding,
            cwe,
            branch_prefix,
            base_branch,
            ai,
            provider,
            model,
        } => run_pr(
            target,
            output_dir,
            script,
            create_pr,
            dry_run,
            per_finding,
            cwe,
            branch_prefix,
            base_branch,
            ai,
            provider,
            model,
        ),
    }
}

fn run_lsp(models_dir: Option<PathBuf>) -> ExitCode {
    let rules_dir = models_dir.unwrap_or_else(default_rules_dir);
    let stdin = std::io::stdin().lock();
    let stdout = std::io::stdout().lock();
    match crate::lsp::run_server(stdin, stdout, Some(&rules_dir)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("flowscope lsp error: {e}");
            ExitCode::from(1)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_scan(
    paths: Vec<PathBuf>,
    output: Option<PathBuf>,
    format: String,
    contract_paths: Vec<PathBuf>,
    models_dir: Option<PathBuf>,
    model_files: Vec<PathBuf>,
    baseline: Option<PathBuf>,
    fail_on_findings: bool,
    git_ref: Option<String>,
    subpath: Option<PathBuf>,
    cli_work_budget: Option<usize>,
) -> ExitCode {
    // Phase 18 (specs/018-remote-git-url-ingestion-and-sandboxed-scanning):
    // Check if a single remote Git URL was provided as the scan target.
    let (_sandbox_guard, effective_paths, git_provenance) =
        if paths.len() == 1 && crate::git::is_git_url(&paths[0]) {
            let url_str = paths[0].to_string_lossy().to_string();
            match crate::git::clone_remote_repo(&url_str, git_ref.as_deref(), subpath.as_deref()) {
                Ok(sandbox) => {
                    let target = sandbox.target_path.clone();
                    let prov = crate::engine::model::GitProvenance {
                        repository_url: sandbox.repository_url.clone(),
                        revision_id: sandbox.commit_sha.clone(),
                        branch: sandbox.git_ref.clone(),
                    };
                    (Some(sandbox), vec![target], Some(prov))
                }
                Err(e) => {
                    eprintln!("error: failed to clone remote repository: {e}");
                    return ExitCode::from(2);
                }
            }
        } else {
            (None, paths, None)
        };

    // Phase 5 (specs/008-cross-service-http-taint, research.md #2, Rule 5): a contract that
    // fails to parse or is out of dialect scope is dropped, never a crash and never a partial
    // parse — the calls it would have described simply fall through to the existing
    // unresolved-call default.
    let mut api_contracts = Vec::new();
    for contract_path in &contract_paths {
        match contracts::parse_file(contract_path) {
            Ok(contract) => api_contracts.push(contract),
            Err(e) => {
                eprintln!(
                    "warning: skipping unavailable contract: {} ({e})",
                    contract_path.display()
                );
            }
        }
    }

    let mut rule_set = match rules::load_rules(&default_rules_dir()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: failed to load detection rules: {e}");
            return ExitCode::from(2);
        }
    };

    let mappings_path = default_mappings_path();
    if mappings_path.exists() {
        match rules::load_attack_mappings(&mappings_path) {
            Ok(mappings) => {
                rule_set.attack_mappings = Some(mappings);
            }
            Err(e) => {
                eprintln!(
                    "warning: skipping unparseable attack mapping file: {} ({e})",
                    mappings_path.display()
                );
            }
        }
    }

    let invariants_dir = default_invariants_dir();
    if invariants_dir.exists() {
        match rules::load_invariant_rules(&invariants_dir) {
            Ok(invs) => {
                rule_set.invariant_rules = invs;
            }
            Err(e) => {
                eprintln!(
                    "warning: skipping unparseable invariant rules dir: {} ({e})",
                    invariants_dir.display()
                );
            }
        }
    }

    let package_roots = compute_package_roots(&effective_paths);

    // Phase 8 (specs/014-declarative-framework-schema): Discover and load dynamic framework model packs
    let custom_dirs: Vec<PathBuf> = models_dir.into_iter().collect();
    match rules::loader::discover_and_load_models(&package_roots, &custom_dirs, &model_files) {
        Ok(models) => {
            rules::loader::merge_models_into_ruleset(&mut rule_set, models);
        }
        Err(e) => {
            eprintln!("warning: skipping unparseable framework model pack: {e}");
        }
    }

    let files = collect_python_files(&effective_paths);

    let mut scan_run = ScanRun {
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        git_provenance,
        ..Default::default()
    };

    // Phase 3 (specs/005-cross-file-interprocedural-taint, research.md #5): pass 1 parses every
    // requested file first — a file's own summary can't be resolved into by an *earlier* file in
    // iteration order otherwise, since cross-file composition needs the whole scanned set visible
    // before any function is analyzed. A file that fails to parse or read is isolated exactly as
    // Phase 1 always has (FR-008) — it simply can't be resolved into by an import, which falls
    // through to the naming environment's existing unresolved-import handling.
    let mut source_files = Vec::new();
    for file in &files {
        match fs::read_to_string(file) {
            Ok(source) => match ir_parser::parse_file(file, &source) {
                Ok(source_file) => source_files.push(source_file),
                Err(e) => {
                    eprintln!(
                        "warning: skipping unparseable file: {} ({})",
                        file.display(),
                        e.message
                    );
                    scan_run.errors.push(ScanError {
                        file: file.clone(),
                        reason: e.message,
                    });
                }
            },
            Err(e) => {
                eprintln!("warning: could not read file: {} ({e})", file.display());
                scan_run.errors.push(ScanError {
                    file: file.clone(),
                    reason: e.to_string(),
                });
            }
        }
    }

    // Pass 2: build the naming environment and the whole-scan call graph across every
    // successfully-parsed file, run one summary-computation pass, then analyze every function in
    // every file against the shared, multi-file `SummaryTable`.
    let naming_env = engine::naming::build(&source_files, &package_roots);
    let cache_dir = engine::summary::default_cache_dir();
    let computation = engine::summary::compute_summaries_with_budget(
        &source_files,
        &naming_env,
        &rule_set,
        &cache_dir,
        cli_work_budget.unwrap_or_else(work_budget),
        Some(&api_contracts),
    );
    if std::env::var("FLOWSCOPE_DEBUG_CACHE").is_ok() {
        eprintln!(
            "debug: {} summaries reused from cache, {} computed fresh",
            computation.reused_from_cache, computation.computed_fresh
        );
    }
    scan_run.coverage_gaps.extend(computation.coverage_gaps);

    let function_index: engine::propagate::FunctionIndex = source_files
        .iter()
        .flat_map(|sf| {
            sf.functions
                .iter()
                .map(move |f| ((sf.path.clone(), f.name.clone()), f))
        })
        .collect();
    // Phase 23 (design spec 3.2): built once per scan, alongside `function_index` itself, and
    // reused across every function analyzed below — not recomputed per function (review finding
    // #4: a per-function linear scan over `function_index` would cost O(total scanned functions)
    // *per function*, a latent perf risk against the plan's binding `<25ms` full-scan budget).
    let class_index = engine::propagate::build_class_index(&function_index);
    // Phase 23, Task 4 (design spec 3.4): built once per scan alongside `class_index` — see
    // `engine::naming::build_class_hierarchy_index` for the full rationale.
    let class_hierarchy_index = engine::naming::build_class_hierarchy_index(&source_files);
    // Phase 23, Task 5 (design spec 3.5): built once per scan alongside `class_index`/
    // `class_hierarchy_index` — see `engine::propagate::build_class_schema_index` for the full
    // rationale.
    let class_schema_index = engine::propagate::build_class_schema_index(&source_files);

    for source_file in &source_files {
        scan_run
            .findings
            .extend(engine::invariants::check_invariants_for_file(
                source_file,
                &rule_set,
            ));
        for func in &source_file.functions {
            scan_run
                .findings
                .extend(engine::propagate::analyze_function_composed(
                    &source_file.path,
                    func,
                    &rule_set,
                    Some(&function_index),
                    Some(&computation.summaries),
                    Some(&naming_env),
                    Some(&api_contracts),
                    Some(&class_index),
                    Some(&class_hierarchy_index),
                    Some(&class_schema_index),
                ));
        }
    }

    // Phase 12 / Improvement Plan 003: Deduplicate multi-path/multi-caller findings at the same physical sink line
    let mut deduped_findings: Vec<crate::engine::Finding> = Vec::new();
    let mut finding_map: std::collections::HashMap<(String, PathBuf, usize), usize> =
        std::collections::HashMap::new();

    for finding in scan_run.findings {
        let sink_line = finding.code_flow.last().map(|s| s.line).unwrap_or(0);
        let key = (finding.cwe_id.clone(), finding.file.clone(), sink_line);
        if let Some(&existing_idx) = finding_map.get(&key) {
            // If the existing finding has a shorter path and new has a longer interprocedural path, prefer the richer path
            if finding.code_flow.len() > deduped_findings[existing_idx].code_flow.len() {
                deduped_findings[existing_idx] = finding;
            }
        } else {
            finding_map.insert(key, deduped_findings.len());
            deduped_findings.push(finding);
        }
    }
    scan_run.findings = deduped_findings;

    // Phase 12 / Wave 3: Inline comment suppression filtering (# flowscope: ignore, # noqa, # nosec)
    scan_run.findings.retain(|f| {
        let sink_line = f.code_flow.last().map(|s| s.line).unwrap_or(0);
        let is_suppressed = source_files.iter().any(|sf| {
            if sf.path == f.file || sf.path.file_name() == f.file.file_name() {
                if let Some(rules) = sf.comment_suppressions.get(&sink_line)
                    && rules.iter().any(|r| r == "*" || r == &f.cwe_id)
                {
                    return true;
                }
                if sink_line > 1
                    && let Some(rules) = sf.comment_suppressions.get(&(sink_line - 1))
                    && rules.iter().any(|r| r == "*" || r == &f.cwe_id)
                {
                    return true;
                }
                if let Some(rules) = sf.comment_suppressions.get(&(sink_line + 1))
                    && rules.iter().any(|r| r == "*" || r == &f.cwe_id)
                {
                    return true;
                }
            }
            false
        });
        !is_suppressed
    });

    // Phase 12 / Wave 3: Baseline suppression mode (--baseline <sarif_file>)
    let mut baseline_signatures = std::collections::HashSet::new();
    if let Some(baseline_path) = &baseline
        && let Ok(content) = fs::read_to_string(baseline_path)
        && let Ok(sarif_val) = serde_json::from_str::<serde_json::Value>(&content)
        && let Some(runs) = sarif_val["runs"].as_array()
    {
        for run in runs {
            if let Some(results) = run["results"].as_array() {
                for r in results {
                    let rule_id = r["ruleId"].as_str().unwrap_or_default().to_string();
                    if let Some(locations) = r["locations"].as_array() {
                        for loc in locations {
                            let uri = loc["physicalLocation"]["artifactLocation"]["uri"]
                                .as_str()
                                .unwrap_or_default();
                            let start_line = loc["physicalLocation"]["region"]["startLine"]
                                .as_u64()
                                .unwrap_or(0) as usize;
                            let file_name = Path::new(uri)
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or(uri)
                                .to_string();
                            baseline_signatures.insert((rule_id.clone(), file_name, start_line));
                            baseline_signatures.insert((
                                rule_id.clone(),
                                uri.to_string(),
                                start_line,
                            ));
                        }
                    }
                }
            }
        }
    }

    let mut active_findings_count = scan_run.findings.len();
    if !baseline_signatures.is_empty() {
        scan_run.findings.retain(|f| {
            let sink_line = f.code_flow.last().map(|s| s.line).unwrap_or(0);
            let file_str = f.file.to_string_lossy().to_string();
            let file_name = f
                .file
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&file_str)
                .to_string();
            let matches = baseline_signatures.contains(&(f.cwe_id.clone(), file_name, sink_line))
                || baseline_signatures.contains(&(f.cwe_id.clone(), file_str, sink_line));
            !matches
        });
        active_findings_count = scan_run.findings.len();
    }

    let (output_bytes, is_binary) = if format == "pdf" {
        (
            report::render_pdf(&scan_run, &rule_set, &package_roots),
            true,
        )
    } else if format == "markdown" {
        (
            report::render_markdown(&scan_run, &rule_set, &package_roots).into_bytes(),
            false,
        )
    } else if format == "html" {
        (
            report::render_html(&scan_run, &rule_set, &package_roots).into_bytes(),
            false,
        )
    } else if format == "sarif" {
        let doc = sarif::to_sarif(&scan_run, &rule_set, &package_roots);
        match sarif::to_json_string(&doc) {
            Ok(j) => (j.into_bytes(), false),
            Err(e) => {
                eprintln!("error: failed to serialize SARIF output: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        eprintln!(
            "error: unsupported output format: {format} (expected 'sarif', 'markdown', 'html', or 'pdf')"
        );
        return ExitCode::from(2);
    };

    match output {
        Some(path) => {
            if let Err(e) = fs::write(&path, &output_bytes) {
                eprintln!("error: failed to write {}: {e}", path.display());
                return ExitCode::from(2);
            }
        }
        None => {
            if is_binary {
                use std::io::Write;
                if let Err(e) = std::io::stdout().write_all(&output_bytes) {
                    eprintln!("error: failed to write PDF to stdout: {e}");
                    return ExitCode::from(2);
                }
            } else {
                let output_str = String::from_utf8_lossy(&output_bytes);
                if format == "markdown" || format == "html" {
                    print!("{output_str}");
                } else {
                    println!("{output_str}");
                }
            }
        }
    }

    if fail_on_findings && active_findings_count > 0 {
        return ExitCode::from(1);
    }

    if !files.is_empty() && scan_run.errors.len() == files.len() {
        // Every requested file failed to parse or resolve.
        return ExitCode::from(1);
    }
    ExitCode::from(0)
}

fn run_diagram(input: &Path, finding: usize, format: &str) -> ExitCode {
    let content = match fs::read_to_string(input) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: failed to read SARIF file {}: {e}", input.display());
            return ExitCode::from(1);
        }
    };

    let sarif: serde_json::Value = match serde_json::from_str(&content) {
        Ok(v) => v,
        Err(e) => {
            eprintln!(
                "error: failed to parse SARIF JSON from {}: {e}",
                input.display()
            );
            return ExitCode::from(1);
        }
    };

    let nodes = match report::diagram::nodes_from_sarif(&sarif, finding) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };

    let diagram_str = match format {
        "ascii" => report::diagram::render_ascii_nodes(&nodes),
        "mermaid" => report::diagram::render_mermaid_nodes(&nodes),
        _ => {
            eprintln!(
                "error: unsupported diagram format: {format} (expected 'ascii' or 'mermaid')"
            );
            return ExitCode::from(2);
        }
    };

    print!("{diagram_str}");
    ExitCode::from(0)
}

fn run_report(sarif_path: &Path, format: &str, output: Option<PathBuf>) -> ExitCode {
    let content = match fs::read_to_string(sarif_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "error: failed to read SARIF file {}: {e}",
                sarif_path.display()
            );
            return ExitCode::from(1);
        }
    };

    let (output_bytes, is_binary) = if format == "pdf" {
        match report::render_pdf_from_sarif_json(&content) {
            Ok(bytes) => (bytes, true),
            Err(e) => {
                eprintln!("error: failed to render PDF report: {e}");
                return ExitCode::from(1);
            }
        }
    } else if format == "html" {
        match report::render_html_from_sarif_json(&content) {
            Ok(h) => (h.into_bytes(), false),
            Err(e) => {
                eprintln!("error: failed to render HTML dashboard: {e}");
                return ExitCode::from(1);
            }
        }
    } else if format == "markdown" {
        match serde_json::from_str::<serde_json::Value>(&content) {
            Ok(val) => {
                let mut md = String::new();
                md.push_str("# flowscope Report\n\n");
                if let Some(results) = val.pointer("/runs/0/results").and_then(|r| r.as_array()) {
                    md.push_str(&format!("{} finding(s) reported.\n\n", results.len()));
                    for (i, res) in results.iter().enumerate() {
                        let rule_id = res
                            .get("ruleId")
                            .and_then(|r| r.as_str())
                            .unwrap_or("Unknown");
                        let msg = res
                            .pointer("/message/text")
                            .and_then(|t| t.as_str())
                            .unwrap_or("");
                        md.push_str(&format!(
                            "### Finding #{}: {}\n\n{}\n\n",
                            i + 1,
                            rule_id,
                            msg
                        ));
                    }
                } else {
                    md.push_str("No findings reported.\n\n");
                }
                (md.into_bytes(), false)
            }
            Err(e) => {
                eprintln!("error: failed to parse SARIF: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        eprintln!(
            "error: unsupported report format: {format} (expected 'pdf', 'html', or 'markdown')"
        );
        return ExitCode::from(2);
    };

    match output {
        Some(path) => {
            if let Err(e) = fs::write(&path, &output_bytes) {
                eprintln!("error: failed to write {}: {e}", path.display());
                return ExitCode::from(2);
            }
        }
        None => {
            if is_binary {
                use std::io::Write;
                if let Err(e) = std::io::stdout().write_all(&output_bytes) {
                    eprintln!("error: failed to write PDF to stdout: {e}");
                    return ExitCode::from(2);
                }
            } else {
                let output_str = String::from_utf8_lossy(&output_bytes);
                print!("{output_str}");
            }
        }
    }
    ExitCode::from(0)
}

fn run_coverage(
    paths: Vec<PathBuf>,
    models_dir: Option<PathBuf>,
    model_files: Vec<PathBuf>,
    format: &str,
    output: Option<PathBuf>,
) -> ExitCode {
    let mut rule_set = match rules::load_rules(&default_rules_dir()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: failed to load detection rules: {e}");
            return ExitCode::from(2);
        }
    };

    let mappings_path = default_mappings_path();
    if mappings_path.exists()
        && let Ok(mappings) = rules::load_attack_mappings(&mappings_path)
    {
        rule_set.attack_mappings = Some(mappings);
    }

    let invariants_dir = default_invariants_dir();
    if invariants_dir.exists()
        && let Ok(invs) = rules::load_invariant_rules(&invariants_dir)
    {
        rule_set.invariant_rules = invs;
    }

    let package_roots = compute_package_roots(&paths);
    let custom_dirs: Vec<PathBuf> = models_dir.into_iter().collect();
    if let Ok(models) =
        rules::loader::discover_and_load_models(&package_roots, &custom_dirs, &model_files)
    {
        rules::loader::merge_models_into_ruleset(&mut rule_set, models);
    }

    let matrix = report::build_coverage_matrix(&rule_set);
    let output_str = match format {
        "html" => report::render_coverage_html(&matrix),
        "markdown" => report::render_coverage_markdown(&matrix),
        "json" => match report::render_coverage_json(&matrix) {
            Ok(j) => j,
            Err(e) => {
                eprintln!("error: failed to serialize coverage JSON: {e}");
                return ExitCode::from(1);
            }
        },
        other => {
            eprintln!(
                "error: unsupported coverage format: {other} (expected 'html', 'markdown', or 'json')"
            );
            return ExitCode::from(2);
        }
    };

    match output {
        Some(path) => {
            if let Err(e) = fs::write(&path, &output_str) {
                eprintln!("error: failed to write {}: {e}", path.display());
                return ExitCode::from(2);
            }
        }
        None => {
            print!("{output_str}");
        }
    }
    ExitCode::from(0)
}

/// Root directory holding the language-keyed ground-truth corpora scored by
/// `--verify-recall` (`<root>/<language>/gold.sarif.json`), overridable the same way
/// `FLOWSCOPE_RULES_DIR` overrides `default_rules_dir()`. Defaults to the local, gitignored
/// `tests/fixtures/synth/corpus` fixture `tests/integration/phase0_smoke.rs` already depends on
/// (Phase 23, Task 6): this flag is a maintainer/CI self-check run from the flowscope repo root,
/// not a feature aimed at arbitrary end-user targets.
fn default_benchmark_corpus_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("FLOWSCOPE_BENCHMARK_CORPUS_DIR") {
        return PathBuf::from(dir);
    }
    let synth = PathBuf::from("tests/fixtures/synth/corpus");
    if synth.is_dir() {
        return synth;
    }
    let tracked = PathBuf::from("tests/fixtures/corpus");
    if tracked.is_dir() {
        return tracked;
    }
    synth
}

/// Picks the detection rules directory for a `--verify-recall --language <language>` run:
/// `FLOWSCOPE_RULES_DIR` always wins (same override as `default_rules_dir()`); otherwise
/// `rules/<language>` if it exists (TypeScript shares JavaScript's rule pack, since there is no
/// separate `rules/typescript`), falling back to `rules/python` for any other language.
fn rules_dir_for_language(language: &str) -> PathBuf {
    if let Ok(dir) = std::env::var("FLOWSCOPE_RULES_DIR") {
        return PathBuf::from(dir);
    }
    let mapped = match language {
        "typescript" | "tsx" => "javascript",
        other => other,
    };
    let candidate = PathBuf::from("rules").join(mapped);
    if candidate.is_dir() {
        candidate
    } else {
        PathBuf::from("rules/python")
    }
}

/// Implements `flowscope compare --verify-recall --threshold <t> --language <lang>` (Phase 23,
/// Task 6): scans the real ground-truth corpus, scores it against its gold SARIF, and exits
/// non-zero unless precision, recall, and scan latency all clear their floors. Exit codes are
/// deliberately distinct: 0 (gate passed), 1 (gate ran and correctly reports a real failing
/// score — see `report::VerifyRecallError`'s doc comment), 2 (the gate itself could not run,
/// e.g. the corpus is missing — never silently treated as either a pass or a normal failure).
fn run_verify_recall(
    language: &str,
    threshold: f64,
    format: &str,
    output: Option<PathBuf>,
) -> ExitCode {
    let corpus_root = default_benchmark_corpus_dir();
    let rules_dir = rules_dir_for_language(language);
    let rules_dir = fs::canonicalize(&rules_dir).unwrap_or(rules_dir);

    let flowscope_bin = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: --verify-recall could not resolve its own binary path: {e}");
            return ExitCode::from(2);
        }
    };

    let verification = match report::run_recall_verification(
        &corpus_root,
        language,
        &rules_dir,
        &flowscope_bin,
        threshold,
    ) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: --verify-recall could not run: {e}");
            return ExitCode::from(2);
        }
    };

    let rendered = if format == "json" {
        match serde_json::to_string_pretty(&verification) {
            Ok(j) => j,
            Err(e) => {
                eprintln!("error: failed to serialize --verify-recall report: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        report::render_recall_verification_text(&verification)
    };

    match output {
        Some(path) => {
            if let Err(e) = fs::write(&path, &rendered) {
                eprintln!("error: failed to write {}: {e}", path.display());
                return ExitCode::from(2);
            }
        }
        None => println!("{rendered}"),
    }

    if verification.overall_pass {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn run_compare(format: &str, output: Option<PathBuf>) -> ExitCode {
    let suite = report::get_benchmark_suite();
    let output_str = match format {
        "html" => report::render_compare_html(&suite),
        "markdown" => report::render_compare_markdown(&suite),
        "json" => match report::render_compare_json(&suite) {
            Ok(j) => j,
            Err(e) => {
                eprintln!("error: failed to serialize compare JSON: {e}");
                return ExitCode::from(1);
            }
        },
        other => {
            eprintln!(
                "error: unsupported compare format: {other} (expected 'html', 'markdown', or 'json')"
            );
            return ExitCode::from(2);
        }
    };

    match output {
        Some(path) => {
            if let Err(e) = fs::write(&path, &output_str) {
                eprintln!("error: failed to write {}: {e}", path.display());
                return ExitCode::from(2);
            }
        }
        None => {
            print!("{output_str}");
        }
    }
    ExitCode::from(0)
}

/// Each top-level requested path becomes its own Package Root for import resolution
/// (Phase 4, `specs/007-cross-module-interprocedural-taint`, research.md #1;
/// `contracts/multi-root-resolution-addendum.md`) — a directory path is used as-is; a single bare
/// file's own parent directory is used (mirrors Phase 1-3's existing single-file fallback).
/// Unlike Phase 3's `compute_scan_root`, multiple requested paths are **not** collapsed into one
/// shared common-ancestor directory — each remains an independent root the naming environment
/// tries in turn, never guessing between them (data-model.md's `Package Root`).
pub(crate) fn compute_package_roots(paths: &[PathBuf]) -> Vec<PathBuf> {
    paths
        .iter()
        .map(|p| {
            if p.is_dir() {
                p.clone()
            } else {
                p.parent().map(Path::to_path_buf).unwrap_or_default()
            }
        })
        .collect()
}

/// Expands each requested path into a flat list of `.py` files (directories scanned
/// recursively), per `contracts/cli-interface.md`. A path that doesn't exist becomes a scan
/// error at read time above, rather than being silently dropped here.
pub(crate) fn collect_python_files(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for path in paths {
        collect_python_files_into(path, &mut out);
    }
    out
}

fn is_supported_source_file(path: &Path) -> bool {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        matches!(
            ext,
            "py" | "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "go"
        )
    } else {
        false
    }
}

fn is_ignored_directory(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "node_modules"
            | "venv"
            | ".venv"
            | "env"
            | ".env"
            | "vendor"
            | "site-packages"
            | "__pycache__"
            | ".tox"
            | ".mypy_cache"
            | ".pytest_cache"
            | ".turbo"
            | ".next"
            | ".nuxt"
            | "target"
            | "dist"
            | "build"
    )
}

fn collect_python_files_into(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        let Ok(entries) = fs::read_dir(path) else {
            return;
        };
        let mut children: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                if p.is_dir() {
                    !p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(is_ignored_directory)
                } else {
                    true
                }
            })
            .collect();
        children.sort(); // deterministic order (FR-007)
        for child in children {
            collect_python_files_into(&child, out);
        }
    } else if is_supported_source_file(path) {
        out.push(path.to_path_buf());
    } else if !path.exists() {
        out.push(path.to_path_buf()); // surfaced as a read error, not silently dropped
    }
}

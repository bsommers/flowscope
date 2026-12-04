//! CLI entrypoint wiring (`contracts/cli-interface.md`): walk requested paths, parse each file
//! with per-file error isolation (FR-008), run the loaded rules through the engine, serialize
//! to SARIF, write to stdout or `--output`.

pub mod args;
pub mod fix;
pub mod init;
pub mod llm;
pub mod model;
pub mod pr;

pub use pr::run_pr;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;

use crate::contracts;
use crate::engine;
pub use crate::engine::pipeline::{
    collect_python_files, collect_source_files, compute_package_roots,
};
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
    PathBuf::from("rules/python")
}

fn default_mappings_path() -> PathBuf {
    if let Ok(path) = std::env::var("FLOWSCOPE_MAPPINGS_PATH") {
        return PathBuf::from(path);
    }
    PathBuf::from("rules/mappings/mitre.json")
}

pub(crate) fn default_invariants_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("FLOWSCOPE_INVARIANTS_DIR") {
        return PathBuf::from(dir);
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
            source_mode,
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
            &source_mode,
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
            source_mode,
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
                    &source_mode,
                )
            } else {
                fix::run_fix(
                    paths,
                    sarif,
                    apply,
                    finding,
                    &default_rules_dir(),
                    &default_invariants_dir(),
                    &source_mode,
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
            score_flow_aware,
            gold,
            scan,
            tolerance,
            source_mode,
        } => {
            if score_flow_aware {
                run_score_flow_aware(gold, scan, tolerance, &format, output)
            } else if verify_recall {
                run_verify_recall(&language, threshold, &format, output, &source_mode)
            } else {
                run_compare(&format, output)
            }
        }
        Command::Lsp { models_dir } => run_lsp(models_dir),
        Command::Llm { command } => llm::run_llm(command, &default_rules_dir()),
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

pub(crate) fn parse_source_mode(raw: &str) -> Result<engine::SourceMode, String> {
    match raw {
        "framework" => Ok(engine::SourceMode::Framework),
        "all-params" => Ok(engine::SourceMode::AllParams),
        other => Err(format!(
            "unsupported --source-mode: '{other}' (expected 'framework' or 'all-params')"
        )),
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
    source_mode_raw: &str,
) -> ExitCode {
    let source_mode = match parse_source_mode(source_mode_raw) {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };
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

    let custom_dirs: Vec<PathBuf> = models_dir.into_iter().collect();
    let (mut scan_run, rule_set, package_roots, total_files_count) =
        match engine::pipeline::ScanPipeline::new(effective_paths)
            .with_rules_dir(default_rules_dir())
            .with_invariants_dir(default_invariants_dir())
            .with_mappings_path(default_mappings_path())
            .with_models(custom_dirs, model_files)
            .with_contracts(api_contracts)
            .with_work_budget(cli_work_budget.unwrap_or_else(work_budget))
            .with_git_provenance(git_provenance)
            .with_source_mode(source_mode)
            .with_warnings(true)
            .execute()
        {
            Ok(res) => res,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        };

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

    if total_files_count > 0 && scan_run.errors.len() == total_files_count {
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
    if let Ok(mappings) = rules::load_attack_mappings(&mappings_path) {
        rule_set.attack_mappings = Some(mappings);
    }

    let invariants_dir = default_invariants_dir();
    if let Ok(invs) = rules::load_invariant_rules(&invariants_dir) {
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
    source_mode_raw: &str,
) -> ExitCode {
    if let Err(msg) = parse_source_mode(source_mode_raw) {
        eprintln!("error: {msg}");
        return ExitCode::from(2);
    }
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

    let verification = match report::run_recall_verification_with_source_mode(
        &corpus_root,
        language,
        &rules_dir,
        &flowscope_bin,
        threshold,
        source_mode_raw,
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

/// Implements `flowscope compare --score-flow-aware --gold <gold.json> --scan <scanner.sarif>`
/// (TRUTH-02/04, Phase 7): the one shared entry point `eval/real_cve.py` and this CLI both use
/// for the flow-aware real-world-CVE matching rule, so the two sides are calling
/// `report::score_flow_aware` itself, not two independent reimplementations of it. Exit codes
/// mirror `run_verify_recall`: 2 means the gate itself could not run (bad args, unreadable/
/// unparsable input), never a silently-fabricated score.
fn run_score_flow_aware(
    gold: Option<PathBuf>,
    scan: Option<PathBuf>,
    tolerance: i64,
    format: &str,
    output: Option<PathBuf>,
) -> ExitCode {
    let (Some(gold_path), Some(scan_path)) = (gold, scan) else {
        eprintln!("error: --score-flow-aware requires both --gold and --scan");
        return ExitCode::from(2);
    };

    let gold_bytes = match fs::read(&gold_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: failed to read {}: {e}", gold_path.display());
            return ExitCode::from(2);
        }
    };
    let gold: Vec<report::GoldFinding> = match serde_json::from_slice(&gold_bytes) {
        Ok(g) => g,
        Err(e) => {
            eprintln!(
                "error: failed to parse {} as gold JSON: {e}",
                gold_path.display()
            );
            return ExitCode::from(2);
        }
    };

    let scan_bytes = match fs::read(&scan_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: failed to read {}: {e}", scan_path.display());
            return ExitCode::from(2);
        }
    };
    let scanner_sarif: serde_json::Value = match serde_json::from_slice(&scan_bytes) {
        Ok(v) => v,
        Err(e) => {
            eprintln!(
                "error: failed to parse {} as SARIF JSON: {e}",
                scan_path.display()
            );
            return ExitCode::from(2);
        }
    };

    let metrics = report::score_flow_aware(&gold, &scanner_sarif, tolerance);

    let rendered = if format == "json" {
        match serde_json::to_string_pretty(&metrics) {
            Ok(j) => j,
            Err(e) => {
                eprintln!("error: failed to serialize --score-flow-aware report: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        format!(
            "TP={} FP={} FN={} TN={} precision={:.4} recall={:.4} f1={:.4} mcc={:+.4}\n",
            metrics.true_positives,
            metrics.false_positives,
            metrics.false_negatives,
            metrics.true_negatives,
            metrics.precision,
            metrics.recall,
            metrics.f1_score,
            metrics.mcc
        )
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

    ExitCode::SUCCESS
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

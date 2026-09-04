//! CLI entrypoint wiring (`contracts/cli-interface.md`): walk requested paths, parse each file
//! with per-file error isolation (FR-008), run the loaded rules through the engine, serialize
//! to SARIF, write to stdout or `--output`.

pub mod args;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;

use crate::engine::{self, ScanError, ScanRun};
use crate::ir::parser as ir_parser;
use crate::rules;
use crate::sarif;

use args::{Cli, Command};

/// Phase 1 loads its rule set relative to the current working directory by default, overridable
/// via `FLOWSCOPE_RULES_DIR` (used by tests that need a different `--output`-URI-relevant CWD,
/// e.g. `tests/integration/phase0_smoke.rs` running from inside the cloned synth corpus so its
/// SARIF URIs match `gold.sarif.json`'s). A fully packaged, location-independent binary would
/// need embedded rule data — out of scope for this phase.
fn default_rules_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("FLOWSCOPE_RULES_DIR") {
        return PathBuf::from(dir);
    }
    PathBuf::from("rules/python")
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
    let Command::Scan {
        paths,
        output,
        format: _,
    } = cli.command;

    let rule_set = match rules::load_rules(&default_rules_dir()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: failed to load detection rules: {e}");
            return ExitCode::from(2);
        }
    };

    let files = collect_python_files(&paths);

    let mut scan_run = ScanRun {
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        ..Default::default()
    };

    let cache_dir = engine::summary::default_cache_dir();
    for file in &files {
        match fs::read_to_string(file) {
            Ok(source) => match ir_parser::parse_file(file, &source) {
                Ok(source_file) => {
                    // Phase 2 (specs/004-intrafile-function-summaries): compute every same-file
                    // function's summary once per file, then compose them at call sites instead
                    // of Phase 1's conservative default — see engine::propagate's module doc.
                    let function_index: engine::propagate::FunctionIndex = source_file
                        .functions
                        .iter()
                        .map(|f| (f.name.clone(), f))
                        .collect();
                    let computation = engine::summary::compute_summaries_with_budget(
                        &source_file.path,
                        &source_file,
                        &rule_set,
                        &cache_dir,
                        work_budget(),
                    );
                    if std::env::var("FLOWSCOPE_DEBUG_CACHE").is_ok() {
                        eprintln!(
                            "debug: {}: {} summaries reused from cache, {} computed fresh",
                            source_file.path.display(),
                            computation.reused_from_cache,
                            computation.computed_fresh
                        );
                    }
                    scan_run.coverage_gaps.extend(computation.coverage_gaps);
                    for func in &source_file.functions {
                        scan_run
                            .findings
                            .extend(engine::propagate::analyze_function_composed(
                                &source_file.path,
                                func,
                                &rule_set,
                                Some(&function_index),
                                Some(&computation.summaries),
                            ));
                    }
                }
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

    let doc = sarif::to_sarif(&scan_run, &rule_set);
    let json = match sarif::to_json_string(&doc) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("error: failed to serialize SARIF output: {e}");
            return ExitCode::from(2);
        }
    };

    match output {
        Some(path) => {
            if let Err(e) = fs::write(&path, json) {
                eprintln!("error: failed to write {}: {e}", path.display());
                return ExitCode::from(2);
            }
        }
        None => println!("{json}"),
    }

    if !files.is_empty() && scan_run.errors.len() == files.len() {
        // Every requested file failed to parse or resolve.
        return ExitCode::from(1);
    }
    ExitCode::from(0)
}

/// Expands each requested path into a flat list of `.py` files (directories scanned
/// recursively), per `contracts/cli-interface.md`. A path that doesn't exist becomes a scan
/// error at read time above, rather than being silently dropped here.
fn collect_python_files(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for path in paths {
        collect_python_files_into(path, &mut out);
    }
    out
}

fn collect_python_files_into(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        let Ok(entries) = fs::read_dir(path) else {
            return;
        };
        let mut children: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        children.sort(); // deterministic order (FR-007)
        for child in children {
            collect_python_files_into(&child, out);
        }
    } else if path.extension().is_some_and(|e| e == "py") {
        out.push(path.to_path_buf());
    } else if !path.exists() {
        out.push(path.to_path_buf()); // surfaced as a read error, not silently dropped
    }
}

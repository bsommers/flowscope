//! CLI handler for `flowscope model` subcommands (Phase 8, `specs/014-declarative-framework-schema`).
//! Implements `flowscope model validate` and `flowscope model list`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::Serialize;

use crate::rules::loader::{
    discover_model_files, load_framework_model_file, load_invariant_rules, load_rules,
};
use crate::rules::model::LoadedModel;
use crate::rules::schema::{ParsedModel, validate_model_file};

#[derive(Debug, Serialize)]
struct ModelSummaryJson {
    name: String,
    version: String,
    framework: String,
    description: Option<String>,
    rules_count: usize,
    invariants_count: usize,
    task_queues_count: usize,
    source_path: String,
}

pub fn run_model_validate(paths: Vec<PathBuf>) -> ExitCode {
    if paths.is_empty() {
        eprintln!("error: no model files or directories specified to validate");
        return ExitCode::from(1);
    }

    let mut yaml_files = Vec::new();
    for p in &paths {
        collect_yaml_files(p, &mut yaml_files);
    }
    yaml_files.sort();
    yaml_files.dedup();

    if yaml_files.is_empty() {
        eprintln!("error: no YAML model files found in specified paths");
        return ExitCode::from(1);
    }

    let mut has_errors = false;
    let mut valid_count = 0usize;

    for file in &yaml_files {
        match validate_model_file(file) {
            Ok(parsed) => {
                valid_count += 1;
                match parsed {
                    ParsedModel::Framework(fm) => {
                        let tq_count = fm
                            .task_queues
                            .as_ref()
                            .map(|t| t.dispatch_methods.len() + t.queue_methods.len())
                            .unwrap_or(0);
                        println!(
                            "✓ {}: valid model '{}' (v{}, framework: '{}', {} rules, {} invariants, {} task queue methods)",
                            file.display(),
                            fm.name,
                            fm.version,
                            fm.framework,
                            fm.rules.len(),
                            fm.invariants.len(),
                            tq_count
                        );
                    }
                    ParsedModel::Rules(rules) => {
                        println!(
                            "✓ {}: valid rule list ({} rules)",
                            file.display(),
                            rules.len()
                        );
                    }
                    ParsedModel::Invariants(invariants) => {
                        println!(
                            "✓ {}: valid invariant rule list ({} invariants)",
                            file.display(),
                            invariants.len()
                        );
                    }
                }
            }
            Err(e) => {
                has_errors = true;
                eprintln!("✗ {}", e);
            }
        }
    }

    if has_errors {
        eprintln!(
            "\nValidation failed: {} of {} files were valid.",
            valid_count,
            yaml_files.len()
        );
        ExitCode::from(1)
    } else {
        println!("\nAll {} model file(s) passed validation.", valid_count);
        ExitCode::from(0)
    }
}

pub fn run_model_list(
    custom_dirs: Vec<PathBuf>,
    custom_files: Vec<PathBuf>,
    format: &str,
    default_rules_dir: &Path,
    default_invariants_dir: &Path,
    _default_mappings_path: &Path,
) -> ExitCode {
    let mut all_models: Vec<LoadedModel> = Vec::new();

    // 1. Built-in rules
    if default_rules_dir.exists()
        && let Ok(builtin) = load_rules(default_rules_dir)
    {
        let sources = builtin
            .rules
            .iter()
            .filter(|r| r.kind == crate::rules::model::Kind::Source)
            .count();
        let sinks = builtin
            .rules
            .iter()
            .filter(|r| r.kind == crate::rules::model::Kind::Sink)
            .count();
        let sanitizers = builtin
            .rules
            .iter()
            .filter(|r| r.kind == crate::rules::model::Kind::Sanitizer)
            .count();
        all_models.push(LoadedModel {
            source_path: default_rules_dir.to_path_buf(),
            model: crate::rules::model::FrameworkModel {
                name: "flowscope-builtin-python".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                framework: "python-core".to_string(),
                description: Some(format!(
                    "Flowscope built-in Python taint rules ({sources} sources, {sinks} sinks, {sanitizers} sanitizers)"
                )),
                rules: builtin.rules,
                invariants: Vec::new(),
                task_queues: None,
            },
        });
    }

    // 2. Built-in invariants
    if default_invariants_dir.exists()
        && let Ok(invs) = load_invariant_rules(default_invariants_dir)
        && !invs.is_empty()
    {
        all_models.push(LoadedModel {
            source_path: default_invariants_dir.to_path_buf(),
            model: crate::rules::model::FrameworkModel {
                name: "flowscope-builtin-invariants".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                framework: "invariants".to_string(),
                description: Some(
                    "Built-in security policy and invariant checks (CSRF, Auth, Secrets)"
                        .to_string(),
                ),
                rules: Vec::new(),
                invariants: invs,
                task_queues: None,
            },
        });
    }

    // 3. Discovered and custom models
    let package_roots: Vec<PathBuf> = Vec::new();
    let discovered_paths = discover_model_files(&package_roots, &custom_dirs, &custom_files);
    for p in discovered_paths {
        if let Ok(loaded) = load_framework_model_file(&p) {
            all_models.push(loaded);
        }
    }

    if format == "json" {
        let summaries: Vec<ModelSummaryJson> = all_models
            .iter()
            .map(|lm| ModelSummaryJson {
                name: lm.model.name.clone(),
                version: lm.model.version.clone(),
                framework: lm.model.framework.clone(),
                description: lm.model.description.clone(),
                rules_count: lm.model.rules.len(),
                invariants_count: lm.model.invariants.len(),
                task_queues_count: lm
                    .model
                    .task_queues
                    .as_ref()
                    .map(|t| t.dispatch_methods.len() + t.queue_methods.len())
                    .unwrap_or(0),
                source_path: lm.source_path.display().to_string(),
            })
            .collect();
        if let Ok(json) = serde_json::to_string_pretty(&summaries) {
            println!("{json}");
            return ExitCode::from(0);
        }
    }

    // Table output
    println!(
        "{:<32} {:<10} {:<15} {:<8} {:<12} {:<12} PATH",
        "MODEL NAME", "VERSION", "FRAMEWORK", "RULES", "INVARIANTS", "TASK QUEUES"
    );
    println!(
        "{:-<32} {:-<10} {:-<15} {:-<8} {:-<12} {:-<12} {:-<30}",
        "", "", "", "", "", "", ""
    );

    let mut total_rules = 0usize;
    let mut total_invariants = 0usize;

    for lm in &all_models {
        let tq_count = lm
            .model
            .task_queues
            .as_ref()
            .map(|t| t.dispatch_methods.len() + t.queue_methods.len())
            .unwrap_or(0);
        total_rules += lm.model.rules.len();
        total_invariants += lm.model.invariants.len();

        println!(
            "{:<32} {:<10} {:<15} {:<8} {:<12} {:<12} {}",
            lm.model.name,
            lm.model.version,
            lm.model.framework,
            lm.model.rules.len(),
            lm.model.invariants.len(),
            tq_count,
            lm.source_path.display()
        );
    }

    println!(
        "\nTotal Models: {}, Total Rules: {}, Total Invariants: {}",
        all_models.len(),
        total_rules,
        total_invariants
    );

    ExitCode::from(0)
}

fn collect_yaml_files(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_file() {
        if path.extension().is_some_and(|e| e == "yaml" || e == "yml") || !path.exists() {
            out.push(path.to_path_buf());
        }
    } else if path.is_dir()
        && let Ok(entries) = fs::read_dir(path)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_yaml_files(&p, out);
            } else if p.extension().is_some_and(|e| e == "yaml" || e == "yml") {
                out.push(p);
            }
        }
    }
}

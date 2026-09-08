//! CLI handler for `flowscope init` (Phase 9, `specs/015-developer-tooling-and-git-integration`).
//! Scaffolds `.flowscope/`, `.flowscope/config.yaml`, and sample model pack templates.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

pub fn run_init(target_path: PathBuf, force: bool) -> ExitCode {
    let base_dir = if target_path.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        target_path
    };

    let flowscope_dir = base_dir.join(".flowscope");
    let models_dir = flowscope_dir.join("models");
    let config_file = base_dir.join(".flowscope.yaml");
    let example_model_file = models_dir.join("example_custom_orm.yaml");

    if flowscope_dir.exists() && !force {
        println!(
            "Notice: Flowscope is already initialized in '{}'. Use '--force' to overwrite templates.",
            base_dir.display()
        );
        return ExitCode::from(0);
    }

    if let Err(e) = fs::create_dir_all(&models_dir) {
        eprintln!(
            "error: failed to create directory '{}': {e}",
            models_dir.display()
        );
        return ExitCode::from(1);
    }

    let config_content = r#"# Flowscope Project Configuration
# Documentation: https://github.com/bsommers/flowscope

version: "1.0"

scan:
  # Output format: "sarif" (default) or "markdown"
  format: "sarif"
  # Fail with non-zero exit code if vulnerabilities are detected
  fail_on_findings: true
  # Directories containing custom framework model packs
  models_dirs:
    - ".flowscope/models"
  # Paths or directories to ignore during scan
  excludes:
    - "tests/"
    - "venv/"
    - ".venv/"
"#;

    if let Err(e) = fs::write(&config_file, config_content) {
        eprintln!(
            "error: failed to write configuration file '{}': {e}",
            config_file.display()
        );
        return ExitCode::from(1);
    }

    let example_model_content = r#"# Custom Framework Model Pack
# Use 'flowscope model validate <path>' to check syntax.

name: "example-custom-orm"
version: "1.0.0"
framework: "custom_orm"
description: "Sample custom model definitions for proprietary ORM/database layer"

rules:
  # Sinks: calls where untrusted input must not reach
  - cwe_id: "CWE-089"
    kind: "sink"
    pattern:
      call: "db.raw_query"
    description: "Raw SQL query execution"

  # Sanitizers: functions that neutralize taint
  - cwe_id: "CWE-089"
    kind: "sanitizer"
    pattern:
      call: "db.escape_param"
    description: "Parameter sanitizer"

invariants:
  # Invariant guards: operations requiring authorization checks
  - cwe_id: "CWE-862"
    description: "Sensitive deletion without authorization guard"
    target_action:
      call: "db.delete_record"
    required_guards:
      - decorator: "login_required"
      - decorator: "permission_required"
      - dependency: "Depends"

task_queues:
  # Custom task queue methods to trace taint across asynchronous worker boundaries
  dispatch_methods:
    - "enqueue_job"
  queue_methods:
    - "queue_work"
"#;

    if let Err(e) = fs::write(&example_model_file, example_model_content) {
        eprintln!(
            "error: failed to write model template '{}': {e}",
            example_model_file.display()
        );
        return ExitCode::from(1);
    }

    println!(
        "✓ Successfully initialized Flowscope in '{}'",
        base_dir.display()
    );
    println!("  Created: {}", config_file.display());
    println!("  Created: {}", example_model_file.display());
    println!();
    println!("Next Steps:");
    println!("  • Run a security scan:             flowscope scan .");
    println!("  • Inspect active framework models: flowscope model list");
    println!("  • Validate custom model packs:     flowscope model validate .flowscope/models/");
    println!("  • Auto-remediate findings:         flowscope fix .");

    ExitCode::from(0)
}

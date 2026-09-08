//! CLI argument parsing (`contracts/cli-interface.md`): `scan <PATH>...`, `--output`,
//! `--format`, plus `clap`'s built-in `--version`/`--help`.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "flowscope",
    version,
    about = "Phase 1: single-function taint detection"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Scan one or more files or directories and emit SARIF v2.1.0.
    Scan {
        /// Files or directories to scan (directories are scanned recursively for `*.py`).
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Write the SARIF document to this file instead of stdout.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Output format: "sarif" (the default) or "markdown".
        #[arg(long, default_value = "sarif")]
        format: String,
        /// An OpenAPI contract file linking a cross-service call to its handler (Phase 5,
        /// `specs/008-cross-service-http-taint`) — repeatable. See `contracts/
        /// cli-interface-addendum.md`.
        #[arg(long = "contract")]
        contracts: Vec<PathBuf>,
        /// Directory containing custom framework model packs (*.yaml) (Phase 8).
        #[arg(long = "models-dir")]
        models_dir: Option<PathBuf>,
        /// Path to a specific framework model pack YAML file (repeatable) (Phase 8).
        #[arg(long = "model")]
        models: Vec<PathBuf>,
    },
    /// Inspect or validate declarative framework model packs (Phase 8).
    Model {
        #[command(subcommand)]
        command: ModelCommand,
    },
    /// Generate a standalone flow diagram for one finding from a prior SARIF file.
    Diagram {
        /// Path to a previously-produced SARIF file.
        #[arg(long)]
        input: PathBuf,
        /// Zero-based index of the finding to render.
        #[arg(long)]
        finding: usize,
        /// Diagram format to emit ("ascii" or "mermaid").
        #[arg(long, default_value = "mermaid")]
        format: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum ModelCommand {
    /// Validate one or more framework model YAML files against the schema.
    Validate {
        /// Model files or directories to validate recursively.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// List all active built-in and discovered framework models.
    List {
        /// Additional directory containing framework model packs.
        #[arg(long = "models-dir")]
        models_dir: Option<PathBuf>,
        /// Path to a specific framework model YAML file (repeatable).
        #[arg(long = "model")]
        models: Vec<PathBuf>,
        /// Output format: "table" (the default) or "json".
        #[arg(long, default_value = "table")]
        format: String,
    },
}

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

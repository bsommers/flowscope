//! CLI argument parsing (`contracts/cli-interface.md`): `scan <PATH>...`, `--output`,
//! `--format`, plus `clap`'s built-in `--version`/`--help`.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

pub const BANNER: &str = r#"
  ▄████████  ▄█        ▄██████▄  ▄█     █▄    ▄████████  ▄████████  ▄██████▄     ▄███████▄    ▄████████ 
  ███    ███ ███       ███    ███ ███     ███  ███    ███ ███    ███ ███    ███   ███    ███   ███    ███ 
  ███    █▀  ███       ███    ███ ███     ███  ███    █▀  ███    █▀  ███    ███   ███    ███   ███    █▀  
 ▄███▄▄▄     ███       ███    ███ ███     ███  ███        ███        ███    ███   ███    ███  ▄███▄▄▄     
▀▀███▀▀▀     ███       ███    ███ ███     ███▀ ██████████ ███        ███    ███ ▀█████████▀  ▀▀███▀▀▀     
  ███        ███       ███    ███ ███     ███         ███ ███    █▄  ███    ███   ███          ███    █▄  
  ███        ███▌    ▄ ███    ███ ███ ▄█▄ ███   ▄█    ███ ███    ███ ███    ███   ███          ███    ███ 
  ███        █████▄▄██  ▀██████▀   ▀███▀███▀  ▄████████▀  ████████▀   ▀██████▀   ▄████▀        ████████▀  
             ▀                                                                                              
  ░▒▓█ TAINT ANALYZER // PURE RUST VECTOR ENGINE █▓▒░
"#;

#[derive(Parser, Debug)]
#[command(
    name = "flowscope",
    version,
    about = "Sub-Second Interprocedural SAST Engine",
    before_help = BANNER
)]
pub struct Cli {
    /// Suppress ASCII banner output
    #[arg(long = "no-banner", global = true, default_value_t = false)]
    pub no_banner: bool,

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
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
        /// Output format: "sarif" (the default), "markdown", "html", or "pdf".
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
        /// Optional baseline SARIF file to compare against; existing findings are suppressed from CI gates.
        #[arg(long = "baseline")]
        baseline: Option<PathBuf>,
        /// Fail with non-zero exit code if vulnerabilities are detected (useful for CI / pre-commit).
        #[arg(long = "fail-on-findings", alias = "strict", default_value_t = false)]
        fail_on_findings: bool,
        /// Optional Git branch, tag, or commit SHA to check out when scanning a remote Git repository URL (Phase 18).
        #[arg(long = "ref", alias = "branch")]
        git_ref: Option<String>,
        /// Optional subpath within a remote Git repository to restrict the scan to (Phase 18).
        #[arg(long)]
        subpath: Option<PathBuf>,
        /// Work budget for interprocedural summary computation fixpoint loop (Phase 25).
        #[arg(long = "work-budget")]
        work_budget: Option<usize>,
        /// Parameter source seeding mode: "framework" (default, only modeled framework request
        /// sources and entrypoints) or "all-params" (opt-in, treats all function parameters as
        /// taint sources for library/legacy audits) (Phase 9, MODEL-01..02).
        #[arg(long = "source-mode", default_value = "framework")]
        source_mode: String,
    },
    /// Initialize Flowscope configuration and sample model templates in a repository (Phase 9).
    Init {
        /// Target directory to initialize (defaults to current directory).
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Overwrite existing configuration and model templates.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Propose or apply remediation patches for detected security findings (Phase 9).
    Fix {
        /// Python files or directories to fix.
        #[arg(required = false)]
        paths: Vec<PathBuf>,
        /// Path to a previously-produced SARIF file to fix findings from.
        #[arg(long)]
        sarif: Option<PathBuf>,
        /// Apply proposed remediation patches directly to source files on disk.
        #[arg(long, default_value_t = false)]
        apply: bool,
        /// Optional zero-based index of a specific finding to fix.
        #[arg(long)]
        finding: Option<usize>,
        /// Use an AI provider to generate and verify remediation patches.
        #[arg(long, default_value_t = false)]
        ai: bool,
        /// LLM provider to use with --ai (mock, anthropic, openai, gemini, ollama). Defaults to "mock".
        #[arg(long)]
        provider: Option<String>,
        /// Model name override for the selected --provider.
        #[arg(long)]
        model: Option<String>,
        /// Directory to export verified patch files into, instead of (or in addition to) applying them.
        #[arg(long = "export-patches-dir")]
        export_patches_dir: Option<PathBuf>,
        /// Skip the interactive wizard; only apply (with --apply) or export (with --export-patches-dir).
        #[arg(long, default_value_t = false)]
        non_interactive: bool,
        /// Same as `scan --source-mode`. Default `framework`.
        #[arg(long = "source-mode", default_value = "framework")]
        source_mode: String,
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
    /// Convert or render a previously-produced SARIF file into an HTML dashboard, Markdown report, or PDF report.
    Report {
        /// Path to a previously-produced SARIF file.
        #[arg(required = true)]
        sarif: PathBuf,
        /// Output format: "html" (the default), "markdown", or "pdf".
        #[arg(long, default_value = "html")]
        format: String,
        /// Write the rendered report to this file instead of stdout.
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
    },
    /// Generate a comprehensive vulnerability and attack vector coverage matrix (Phase 17).
    Coverage {
        /// Optional target directories or package roots to inspect for custom model packs.
        #[arg(required = false)]
        paths: Vec<PathBuf>,
        /// Directory containing custom framework model packs (*.yaml).
        #[arg(long = "models-dir")]
        models_dir: Option<PathBuf>,
        /// Path to a specific framework model pack YAML file (repeatable).
        #[arg(long = "model")]
        models: Vec<PathBuf>,
        /// Output format: "html" (the default), "markdown", or "json".
        #[arg(long, default_value = "html")]
        format: String,
        /// Write the rendered report to this file instead of stdout.
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
    },
    /// Generate a multi-scanner comparative benchmark report with embedded charts (Phase 17).
    Compare {
        /// Output format: "html" (the default), "markdown", or "json". With --verify-recall,
        /// "json" emits a machine-readable report and anything else emits plain text.
        #[arg(long, default_value = "html")]
        format: String,
        /// Write the rendered report to this file instead of stdout.
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
        /// Re-scan the ground-truth corpus for --language and gate on real measured
        /// precision/recall (against --threshold) and scan latency (< 25ms), exiting non-zero
        /// if any floor isn't met (Phase 23, Task 6).
        #[arg(long = "verify-recall", default_value_t = false)]
        verify_recall: bool,
        /// Precision/recall floor used by --verify-recall (default 0.85).
        #[arg(long, default_value_t = 0.85)]
        threshold: f64,
        /// Ground-truth corpus language to verify against --verify-recall (default "python").
        #[arg(long, default_value = "python")]
        language: String,
        /// Score a scanner SARIF file against a gold-findings JSON file using the shared
        /// flow-aware matching rule (TRUTH-02/04, Phase 7) instead of rendering the benchmark
        /// suite. Requires --gold and --scan. `eval/real_cve.py` calls this exact mode so
        /// `eval/` and `src/report/compare.rs` never diverge on a matching decision.
        #[arg(long = "score-flow-aware", default_value_t = false)]
        score_flow_aware: bool,
        /// Gold-findings JSON for --score-flow-aware: an array of
        /// `{"uri": ..., "start_line": ..., "cwe_id": ...}` objects.
        #[arg(long)]
        gold: Option<PathBuf>,
        /// Scanner SARIF JSON file for --score-flow-aware.
        #[arg(long)]
        scan: Option<PathBuf>,
        /// Line-number tolerance for --score-flow-aware (default 3, matching
        /// GOLD_MATCH_LINE_TOLERANCE).
        #[arg(long, default_value_t = 3)]
        tolerance: i64,
        /// Parameter source seeding mode for --verify-recall. The synth gold corpus is
        /// bare-parameter, so the default is "all-params". Pass "framework" to score only
        /// modeled request sources (Phase 9).
        #[arg(long = "source-mode", default_value = "all-params")]
        source_mode: String,
    },
    /// Run the Language Server Protocol (LSP) daemon for IDE live linting (Phase 22).
    Lsp {
        /// Optional directory containing custom framework model packs (*.yaml).
        #[arg(long = "models-dir")]
        models_dir: Option<PathBuf>,
    },
    /// Automatically generate GitHub Pull Requests for detected vulnerabilities.
    Pr {
        /// Target directory or remote Git URL (e.g. `.` or `https://github.com/org/repo.git`).
        #[arg(default_value = ".")]
        target: PathBuf,
        /// Directory to write PR artifacts (`PULL_REQUEST.md`, `remediation.patch`, `gh_pr.sh`).
        #[arg(long = "output-dir", short = 'o')]
        output_dir: Option<PathBuf>,
        /// Emit a standalone POSIX-compliant bash script (`gh_pr.sh`) to execute PR creation.
        #[arg(long)]
        script: Option<PathBuf>,
        /// Execute branch creation, commit, push, and create PR via GitHub CLI or API.
        #[arg(long = "create-pr", default_value_t = false)]
        create_pr: bool,
        /// Perform scan and synthesis without altering Git state or making network calls.
        #[arg(long = "dry-run", default_value_t = false)]
        dry_run: bool,
        /// Generate separate PRs/branches per vulnerability finding instead of a consolidated PR.
        #[arg(long = "per-finding", default_value_t = false)]
        per_finding: bool,
        /// Filter findings to a specific CWE class (e.g. CWE-089, CWE-079).
        #[arg(long)]
        cwe: Option<String>,
        /// Branch naming prefix.
        #[arg(long = "branch-prefix", default_value = "flowscope/fix-")]
        branch_prefix: String,
        /// Base target branch on remote (default: auto-detected default branch).
        #[arg(long = "base-branch")]
        base_branch: Option<String>,
        /// Enable AI-assisted contextual patch synthesis.
        #[arg(long = "ai", default_value_t = false)]
        ai: bool,
        /// AI provider for --ai (mock, anthropic, openai, gemini, ollama).
        #[arg(long)]
        provider: Option<String>,
        /// Model override for selected --provider.
        #[arg(long)]
        model: Option<String>,
    },
    /// Opt-in LLM verdicts and library spec mining. `flowscope scan` does not use this.
    Llm {
        #[command(subcommand)]
        command: LlmCommand,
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

#[derive(Subcommand, Debug)]
pub enum LlmCommand {
    /// Request one cached verdict. A repeat with the same finding, context, model, and prompt version does not call the provider.
    Verdict {
        /// Finding id, for example `CWE-089:app.py:12`.
        #[arg(long)]
        finding: String,
        /// File whose text is the code context sent to the provider (capped at 32 KiB).
        #[arg(long)]
        context: PathBuf,
        /// Provider: `ollama` (default, local), `openai`, `anthropic`, `gemini`, or `mock`.
        #[arg(long, default_value = "ollama")]
        provider: String,
        /// Model id. Changing it invalidates the cache entry.
        #[arg(long)]
        model: Option<String>,
        /// Cache directory. Defaults to `.flowscope/llm-cache` or `FLOWSCOPE_LLM_CACHE_DIR`.
        #[arg(long = "cache-dir")]
        cache_dir: Option<PathBuf>,
    },
    /// Mine a reviewable framework-model YAML from a library. The rule loader ignores it until the unreviewed marker is removed.
    Mine {
        /// Library file or directory to read through the Tree-sitter IR.
        #[arg(long)]
        library: PathBuf,
        /// Directory for the unreviewed YAML. Must not be the rule pack.
        #[arg(long)]
        out: PathBuf,
        /// Provider: `ollama` (default, local), `openai`, `anthropic`, `gemini`, or `mock`.
        #[arg(long, default_value = "ollama")]
        provider: String,
        /// Model id. Changing it invalidates the cache entry.
        #[arg(long)]
        model: Option<String>,
        /// Cache directory. Defaults to `.flowscope/llm-cache` or `FLOWSCOPE_LLM_CACHE_DIR`.
        #[arg(long = "cache-dir")]
        cache_dir: Option<PathBuf>,
    },
    /// Run opt-in semantic detectors for authorization-family CWEs (862, 863, 306, 287, 269, 352, 276).
    Detect {
        /// Files or directories to inspect using `context.rs` function slices.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Write the SARIF document to this file instead of stdout.
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
        /// Provider: `ollama` (default, local), `openai`, `anthropic`, `gemini`, or `mock`.
        #[arg(long, default_value = "ollama")]
        provider: String,
        /// Model id. Changing it invalidates the cache entry.
        #[arg(long)]
        model: Option<String>,
        /// Cache directory. Defaults to `.flowscope/llm-cache` or `FLOWSCOPE_LLM_CACHE_DIR`.
        #[arg(long = "cache-dir")]
        cache_dir: Option<PathBuf>,
        /// Optional comma-separated subset of authorization-family CWEs.
        #[arg(long)]
        cwes: Option<String>,
    },
    /// Annotate an existing SARIF report with false-positive triage verdicts without deleting any findings.
    Triage {
        /// Path to an input SARIF JSON file produced by `flowscope scan`.
        #[arg(long)]
        sarif: PathBuf,
        /// Root directory used to resolve source file URIs for `context.rs` slicing.
        #[arg(long = "source-root", default_value = ".")]
        source_root: PathBuf,
        /// Write the annotated SARIF document to this file instead of stdout.
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
        /// Provider: `ollama` (default, local), `openai`, `anthropic`, `gemini`, or `mock`.
        #[arg(long, default_value = "ollama")]
        provider: String,
        /// Model id. Changing it invalidates the cache entry.
        #[arg(long)]
        model: Option<String>,
        /// Cache directory. Defaults to `.flowscope/llm-cache` or `FLOWSCOPE_LLM_CACHE_DIR`.
        #[arg(long = "cache-dir")]
        cache_dir: Option<PathBuf>,
    },
}

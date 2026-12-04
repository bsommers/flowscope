//! Library crate root for Flowscope: sub-second interprocedural SAST engine.
//!
//! Exposes public modules and pipelines for programmatic integration, testing,
//! and automated security remediation:
//! - [`cli`]: Command-line interface definitions, argument parsers, and command handlers.
//! - [`git`]: Git repository inspection, sandboxing, branch management, and PR dispatch.
//! - [`ir`]: Tree-sitter AST to intermediate representation (IR) translations across languages.
//! - [`llm`]: Opt-in verdict cache and library spec mining. Scan does not call it.
//! - [`lsp`]: Language Server Protocol (LSP 3.17) daemon for real-time in-editor linting.
//! - [`remediation`]: AI and AST automated vulnerability remediation coordinator.
//! - [`report`]: Reporting engines for SARIF, HTML, PDF, diagrams, and GitHub PR synthesis ([`report::pr`]).
//! - [`rules`]: Declarative security rules, invariant definitions, and taxonomy mappings.
//!
//! `src/main.rs` is a thin binary wrapper around [`cli::run`].
pub mod cli;
mod contracts;
mod engine;
pub mod git;
pub mod ir;
pub mod llm;
pub mod lsp;
pub mod remediation;
pub mod report;
pub mod rules;
mod sarif;

pub use cli::run;

//! Library crate root. Exists so integration tests (and, from Task 1 onward, the
//! `remediation` module) can exercise Flowscope's engine/rules/ir pipeline in-process rather
//! than only through the `flowscope` binary. `src/main.rs` is a thin wrapper around this crate.
pub mod cli;
pub mod contracts;
pub mod engine;
pub mod git;
pub mod ir;
pub mod remediation;
pub mod report;
pub mod rules;
pub mod sarif;

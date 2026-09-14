//! Library crate root. Exists so integration tests (and, from Task 1 onward, the
//! `remediation` module) can exercise Flowscope's engine/rules/ir pipeline in-process rather
//! than only through the `flowscope` binary. `src/main.rs` is a thin wrapper around this crate.
//!
//! Only `remediation` (needed by `tests/integration/us1_ai_remediation_context.rs`, a separate
//! crate) and `git`/`report` (already `pub` before this task) are `pub mod` here. The other
//! modules stay plain `mod` — a private `mod X;` declared at the crate root is still fully
//! visible to every other module *within* this crate (privacy restricts access from outside the
//! crate, not between sibling modules), so `remediation`'s internal calls into
//! `crate::cli::compute_package_roots`/`crate::rules::loader::load_rules`/etc. work unchanged.
//! `src/main.rs` is a separate crate (the bin target) that only sees this crate's actual public
//! API, so it gets a narrow `pub use cli::run;` re-export instead of the whole `cli` module.
pub mod cli;
mod contracts;
mod engine;
pub mod git;
pub mod ir;
pub mod lsp;
pub mod remediation;
pub mod report;
pub mod rules;
mod sarif;

pub use cli::run;

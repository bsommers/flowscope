//! AI-assisted code remediation coordinator (Phase 13, Spec 021). Takes a `Finding` from
//! Flowscope's scan engine, slices out just its vulnerable code context, and (in later tasks)
//! feeds that context to pluggable LLM providers, verifies proposed patches by re-running the
//! scanner in-memory, and surfaces the result through an interactive CLI wizard.
pub mod context;
pub mod interactive;
pub mod provider;
pub mod verify;

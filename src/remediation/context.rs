//! Isolated, LLM-ready context extraction for a single `Finding` (Task 1, Phase 13/Spec 021).
//!
//! `extract_finding_context` slices out just the vulnerable code region and its dataflow trace
//! from a `Finding` — never a whole file or repo — so later tasks can hand a small, bounded
//! context to an LLM provider. `scan_paths` is a reusable in-process scan pipeline (mirroring
//! `crate::cli::fix::generate_proposals_from_scan`'s scanning portion) that turns a list of file
//! paths into real `Finding`s; this task's own integration test needs it to produce a `Finding`
//! to feed into `extract_finding_context`, and Tasks 3/4's re-verification logic will reuse it
//! to re-scan a patched file in-memory.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::engine::model::Finding;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextTraceStep {
    pub file: PathBuf,
    pub line: usize,
    pub statement: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileCodeSlice {
    pub file: PathBuf,
    pub start_line: usize,
    pub end_line: usize,
    pub content: String,
    pub enclosing_function: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IsolatedFindingContext {
    pub cwe_id: String,
    pub cwe_title: String,
    pub message: String,
    pub language: String, // "python" | "javascript" | "typescript"
    pub target_files: Vec<PathBuf>,
    pub trace_steps: Vec<ContextTraceStep>,
    pub code_snippets: Vec<FileCodeSlice>,
    pub imports: Vec<String>,
    pub framework: Option<String>,
}

/// `.ts`/`.tsx` -> `"typescript"`, `.js`/`.jsx`/`.mjs`/`.cjs` -> `"javascript"`, else
/// `"python"`. Uses `Path::extension()` rather than string-suffix matching, since
/// `Path::ends_with` matches whole path *components*, not string suffixes, and would silently
/// misclassify every file.
pub(crate) fn detect_language(file: &Path) -> String {
    match file.extension().and_then(|e| e.to_str()) {
        Some("ts") | Some("tsx") => "typescript",
        Some("js") | Some("jsx") | Some("mjs") | Some("cjs") => "javascript",
        Some("go") => "go",
        _ => "python",
    }
    .to_string()
}

/// Slices ±10 lines of `source` around the 1-indexed `center_line`, returning
/// `(start_line, end_line, content)`. An empty file yields `(1, 0, "")`; a `center_line` past
/// the end of the file clamps to the last line.
fn slice_around(source: &str, center_line: usize) -> (usize, usize, String) {
    let lines: Vec<&str> = source.lines().collect();
    let total_lines = lines.len();
    if total_lines == 0 {
        return (1, 0, String::new());
    }
    let end_line = (center_line + 10).min(total_lines);
    let start_line = center_line.saturating_sub(10).max(1).min(end_line);
    let content = lines[(start_line - 1)..end_line].join("\n");
    (start_line, end_line, content)
}

/// Extracts an isolated, LLM-ready context for `finding` under `repo_root`.
///
/// `target_files` is the **union** of `finding.file` and every distinct `step.file` across
/// `finding.code_flow`, in order (the finding's own file first, then code-flow files in trace
/// order, deduplicated). A finding's dataflow can span multiple files — a tainted source in one
/// file reaching a sink in another via a call — and every one of those files has to be visible
/// to `RemediationCoordinator`'s sandbox, or its re-scan can come back clean simply because the
/// file holding the actual sink was never copied in (a false `VerifiedResolved`). Still never
/// the whole repo: only the files the finding's own trace touches.
///
/// One `FileCodeSlice` is built per `target_files` entry, each centered on the **last code-flow
/// step that belongs to that same file** — never on a line number borrowed from a step in a
/// different file (which is what a cross-file trace would produce if `code_flow.last().line`
/// were applied blindly to `finding.file`). Files with no code-flow step of their own fall back
/// to line 1. This mirrors how `cli::fix::generate_proposals_from_scan` pairs a step's `file`
/// and `line` together.
pub fn extract_finding_context(
    finding: &Finding,
    repo_root: &Path,
) -> Result<IsolatedFindingContext, String> {
    let language = detect_language(&finding.file);

    let mut target_files: Vec<PathBuf> = vec![finding.file.clone()];
    for step in &finding.code_flow {
        if !target_files.contains(&step.file) {
            target_files.push(step.file.clone());
        }
    }

    let mut code_snippets = Vec::with_capacity(target_files.len());
    for target_file in &target_files {
        let full_path = repo_root.join(target_file);
        let source = fs::read_to_string(&full_path).map_err(|e| {
            format!(
                "failed to read {} for context extraction: {e}",
                full_path.display()
            )
        })?;

        // There is no top-level `line` field on `Finding` — line numbers live only inside
        // `code_flow`. Take the last step *in this file* (its sink, as far as this file is
        // concerned); fall back to line 1 when this file has no step of its own.
        let center_line = finding
            .code_flow
            .iter()
            .rev()
            .find(|s| &s.file == target_file)
            .map(|s| s.line)
            .unwrap_or(1);

        let (start_line, end_line, content) = slice_around(&source, center_line);
        code_snippets.push(FileCodeSlice {
            file: target_file.clone(),
            start_line,
            end_line,
            content,
            // `finding.function` names a function in `finding.file`; it says nothing about the
            // other files a cross-file trace passes through, so don't misattribute it to them.
            enclosing_function: if target_file == &finding.file {
                Some(finding.function.clone())
            } else {
                None
            },
        });
    }

    let sink_line = finding.code_flow.last().map(|s| s.line).unwrap_or(1);

    let trace_steps: Vec<ContextTraceStep> = if finding.code_flow.is_empty() {
        vec![ContextTraceStep {
            file: finding.file.clone(),
            line: sink_line,
            statement: finding.message.clone(),
            description: finding.message.clone(),
        }]
    } else {
        finding
            .code_flow
            .iter()
            .map(|step| ContextTraceStep {
                file: step.file.clone(),
                line: step.line,
                statement: step.message.clone(),
                description: step.message.clone(),
            })
            .collect()
    };

    Ok(IsolatedFindingContext {
        cwe_id: finding.cwe_id.clone(),
        cwe_title: finding.cwe_id.clone(),
        message: finding.message.clone(),
        language,
        target_files,
        trace_steps,
        code_snippets,
        imports: Vec::new(),
        framework: None,
    })
}

/// Turns a list of file/directory paths into real `Finding`s by running the same scanning
/// pipeline as `flowscope scan`/`flowscope fix`. Mirrors the scanning portion of
/// `crate::cli::fix::generate_proposals_from_scan` (stopping before that function's
/// fix-specific `RemediationProposal` conversion), extracted here so this task's test and
/// later tasks' in-memory re-verification can both reuse it. `pub` (not `pub(crate)`) because
/// integration tests live in a separate crate that only sees the `flowscope` lib's public API.
///
/// `cache_dir`: `None` preserves the original behavior (`summary::default_cache_dir()`, i.e.
/// `.flowscope/` under the process's current working directory). `Some(dir)` writes/reads the
/// function-summary cache at `dir` instead — Task 3's `RemediationCoordinator` passes its own
/// temp sandbox directory here so that re-verifying an unverified, LLM-proposed candidate never
/// persists analysis summaries derived from it to a durable, non-sandboxed location (this
/// plan's "0 filesystem leakage" constraint covers cache writes too, not just source writes).
pub fn scan_paths(
    paths: &[PathBuf],
    rules_dir: &Path,
    invariants_dir: &Path,
    cache_dir: Option<&Path>,
) -> Result<Vec<Finding>, String> {
    let mut rule_set = crate::rules::loader::load_rules(rules_dir).map_err(|e| e.to_string())?;

    if invariants_dir.exists()
        && let Ok(invs) = crate::rules::loader::load_invariant_rules(invariants_dir)
    {
        rule_set.invariant_rules = invs;
    }

    let package_roots = crate::cli::compute_package_roots(paths);
    let custom_dirs: Vec<PathBuf> = Vec::new();
    let model_files: Vec<PathBuf> = Vec::new();
    if let Ok(models) =
        crate::rules::loader::discover_and_load_models(&package_roots, &custom_dirs, &model_files)
    {
        crate::rules::loader::merge_models_into_ruleset(&mut rule_set, models);
    }

    let files = crate::cli::collect_python_files(paths);
    let mut source_files = Vec::new();
    for file in &files {
        if let Ok(src) = fs::read_to_string(file)
            && let Ok(sf) = crate::ir::parser::parse_file(file, &src)
        {
            source_files.push(sf);
        }
    }

    let naming_env = crate::engine::naming::build(&source_files, &package_roots);
    let owned_default_cache_dir;
    let effective_cache_dir: &Path = match cache_dir {
        Some(dir) => dir,
        None => {
            owned_default_cache_dir = crate::engine::summary::default_cache_dir();
            &owned_default_cache_dir
        }
    };
    let computation = crate::engine::summary::compute_summaries_with_budget(
        &source_files,
        &naming_env,
        &rule_set,
        effective_cache_dir,
        crate::engine::summary::DEFAULT_WORK_BUDGET,
        None,
    );

    let function_index: crate::engine::propagate::FunctionIndex = source_files
        .iter()
        .flat_map(|sf| {
            sf.functions
                .iter()
                .map(move |f| ((sf.path.clone(), f.name.clone()), f))
        })
        .collect();
    // Phase 23 (design spec 3.2): built once alongside `function_index` — see `cli::mod`'s own
    // call site for the full rationale (review finding #4).
    let class_index = crate::engine::propagate::build_class_index(&function_index);
    // Phase 23, Task 4 (design spec 3.4): built once alongside `class_index` — see
    // `engine::naming::build_class_hierarchy_index` for the full rationale.
    let class_hierarchy_index = crate::engine::naming::build_class_hierarchy_index(&source_files);
    // Phase 23, Task 5 (design spec 3.5): built once alongside `class_index`/
    // `class_hierarchy_index` — see `engine::propagate::build_class_schema_index` for the full
    // rationale.
    let class_schema_index = crate::engine::propagate::build_class_schema_index(&source_files);

    let mut findings = Vec::new();
    for sf in &source_files {
        findings.extend(crate::engine::invariants::check_invariants_for_file(
            sf, &rule_set,
        ));
        for func in &sf.functions {
            findings.extend(crate::engine::propagate::analyze_function_composed(
                &sf.path,
                func,
                &rule_set,
                Some(&function_index),
                Some(&computation.summaries),
                Some(&naming_env),
                None,
                Some(&class_index),
                Some(&class_hierarchy_index),
                Some(&class_schema_index),
            ));
        }
    }

    Ok(findings)
}

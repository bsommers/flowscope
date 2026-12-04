//! Isolated, LLM-ready context extraction for a single `Finding` (Task 1, Phase 13/Spec 021).
//!
//! `extract_finding_context` slices out just the vulnerable code region and its dataflow trace
//! from a `Finding` — never a whole file or repo — so later tasks can hand a small, bounded
//! context to an LLM provider. `scan_paths` is a reusable in-process scan pipeline (backed by
//! `crate::engine::pipeline::ScanPipeline`) that turns a list of file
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
pub fn detect_language(file: &Path) -> String {
    match file.extension().and_then(|e| e.to_str()) {
        Some("ts") | Some("tsx") => "typescript",
        Some("js") | Some("jsx") | Some("mjs") | Some("cjs") => "javascript",
        Some("go") => "go",
        _ => "python",
    }
    .to_string()
}

/// Slices ±`radius` lines of `source` around the 1-indexed `center_line`, returning
/// `(start_line, end_line, content)`. An empty file yields `(1, 0, "")`; a `center_line` past
/// the end of the file clamps to the last line.
pub fn slice_code_around(source: &str, center_line: usize, radius: usize) -> (usize, usize, String) {
    let lines: Vec<&str> = source.lines().collect();
    let total_lines = lines.len();
    if total_lines == 0 {
        return (1, 0, String::new());
    }
    let end_line = (center_line.saturating_add(radius)).min(total_lines);
    let start_line = center_line.saturating_sub(radius).max(1).min(end_line);
    let content = lines[(start_line - 1)..end_line].join("\n");
    (start_line, end_line, content)
}

/// Slices ±10 lines of `source` around the 1-indexed `center_line`, returning
/// `(start_line, end_line, content)`.
fn slice_around(source: &str, center_line: usize) -> (usize, usize, String) {
    slice_code_around(source, center_line, 10)
}

/// Extracts a bounded slice for a single function starting at `start_line` (1-indexed),
/// spanning at most `max_lines` lines.
pub fn extract_function_slice(
    file: &Path,
    source: &str,
    function_name: &str,
    start_line: usize,
    max_lines: usize,
) -> FileCodeSlice {
    let lines: Vec<&str> = source.lines().collect();
    let total_lines = lines.len();
    if total_lines == 0 || max_lines == 0 {
        return FileCodeSlice {
            file: file.to_path_buf(),
            start_line: 1,
            end_line: 0,
            content: String::new(),
            enclosing_function: Some(function_name.to_string()),
        };
    }
    let start = start_line.max(1).min(total_lines);
    let end = start.saturating_add(max_lines - 1).min(total_lines);
    let content = lines[(start - 1)..end].join("\n");
    FileCodeSlice {
        file: file.to_path_buf(),
        start_line: start,
        end_line: end,
        content,
        enclosing_function: Some(function_name.to_string()),
    }
}

/// Reads `file_path` and slices ±`radius` lines around `center_line` for SARIF triage.
pub fn extract_sarif_result_slice(
    file_path: &Path,
    center_line: usize,
    radius: usize,
    enclosing_function: Option<String>,
) -> Result<FileCodeSlice, String> {
    let source = fs::read_to_string(file_path).map_err(|e| {
        format!(
            "failed to read {} for context extraction: {e}",
            file_path.display()
        )
    })?;
    let (start_line, end_line, content) = slice_code_around(&source, center_line, radius);
    Ok(FileCodeSlice {
        file: file_path.to_path_buf(),
        start_line,
        end_line,
        content,
        enclosing_function,
    })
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

/// Turns a list of file/directory paths into real `Finding`s by running the unified
/// [`crate::engine::pipeline::ScanPipeline`] used by `flowscope scan` and `flowscope fix`.
/// `pub` (not `pub(crate)`) because integration tests live in a separate crate that only sees
/// the `flowscope` lib's public API.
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
    // In-process remediation callers (and their tests) analyze library-shaped snippets whose
    // taint enters through parameters. That is `--source-mode all-params`, not the `scan`
    // default of `framework`.
    scan_paths_with_mode(
        paths,
        rules_dir,
        invariants_dir,
        cache_dir,
        crate::engine::SourceMode::AllParams,
    )
}

pub fn scan_paths_with_mode(
    paths: &[PathBuf],
    rules_dir: &Path,
    invariants_dir: &Path,
    cache_dir: Option<&Path>,
    source_mode: crate::engine::SourceMode,
) -> Result<Vec<Finding>, String> {
    let (scan_run, _rule_set, _package_roots, _total_files) =
        crate::engine::pipeline::ScanPipeline::new(paths.to_vec())
            .with_rules_dir(rules_dir)
            .with_invariants_dir(invariants_dir)
            .with_cache_dir(cache_dir.map(Path::to_path_buf))
            .with_source_mode(source_mode)
            .execute()?;
    Ok(scan_run.findings)
}

/// Re-scans `paths` with inline comment suppressions (`# nosec`, `// flowscope: ignore`) disabled
/// so an LLM remediation patch that only appends a suppression comment is never accepted as
/// `VerifiedResolved`.
pub fn scan_paths_ignoring_suppressions(
    paths: &[PathBuf],
    rules_dir: &Path,
    invariants_dir: &Path,
    cache_dir: Option<&Path>,
) -> Result<Vec<Finding>, String> {
    scan_paths_ignoring_suppressions_with_mode(
        paths,
        rules_dir,
        invariants_dir,
        cache_dir,
        crate::engine::SourceMode::AllParams,
    )
}

pub fn scan_paths_ignoring_suppressions_with_mode(
    paths: &[PathBuf],
    rules_dir: &Path,
    invariants_dir: &Path,
    cache_dir: Option<&Path>,
    source_mode: crate::engine::SourceMode,
) -> Result<Vec<Finding>, String> {
    let (scan_run, _rule_set, _package_roots, _total_files) =
        crate::engine::pipeline::ScanPipeline::new(paths.to_vec())
            .with_rules_dir(rules_dir)
            .with_invariants_dir(invariants_dir)
            .with_cache_dir(cache_dir.map(Path::to_path_buf))
            .with_suppressions(false)
            .with_source_mode(source_mode)
            .execute()?;
    Ok(scan_run.findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slice_code_around_handles_empty_and_clamps_bounds() {
        assert_eq!(slice_code_around("", 5, 10), (1, 0, String::new()));
        let src = "l1\nl2\nl3\nl4\nl5";
        assert_eq!(slice_code_around(src, 3, 1), (2, 4, "l2\nl3\nl4".to_string()));
        assert_eq!(slice_code_around(src, 99, 2), (5, 5, "l5".to_string()));
    }

    #[test]
    fn extract_function_slice_bounds_to_max_lines() {
        let src = "def f():\n    a = 1\n    b = 2\n    return a + b\ndef g():\n    pass\n";
        let slice = extract_function_slice(Path::new("app.py"), src, "f", 1, 4);
        assert_eq!(slice.start_line, 1);
        assert_eq!(slice.end_line, 4);
        assert_eq!(slice.enclosing_function.as_deref(), Some("f"));
        assert!(slice.content.contains("return a + b"));
        assert!(!slice.content.contains("def g"));

        let empty = extract_function_slice(Path::new("empty.py"), "", "m", 1, 10);
        assert_eq!((empty.start_line, empty.end_line, empty.content.as_str()), (1, 0, ""));
    }
}

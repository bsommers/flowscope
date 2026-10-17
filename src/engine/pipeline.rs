//! Unified scan pipeline (`PIPE-01`) consolidating file discovery, IR parsing,
//! naming/call-graph index construction, interprocedural summary convergence,
//! invariant checking, taint propagation, finding deduplication, and inline
//! comment suppression filtering across CLI, Fix, Remediation, and LSP entrypoints.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::contracts::ApiContract;
use crate::engine::model::{CoverageGapFinding, GitProvenance};
use crate::engine::summary::{DEFAULT_WORK_BUDGET, SummaryMap};
use crate::engine::{Finding, ScanError, ScanRun};
use crate::ir::SourceFile;
use crate::ir::parser as ir_parser;
use crate::rules::{self, RuleSet};

/// Unified configuration and execution builder for running a Flowscope scan pipeline.
#[derive(Debug, Clone)]
pub struct ScanPipeline {
    pub paths: Vec<PathBuf>,
    pub rules_dir: Option<PathBuf>,
    pub invariants_dir: Option<PathBuf>,
    pub mappings_path: Option<PathBuf>,
    pub custom_models_dirs: Vec<PathBuf>,
    pub model_files: Vec<PathBuf>,
    pub contracts: Vec<ApiContract>,
    pub cache_dir: Option<PathBuf>,
    pub work_budget: usize,
    pub git_provenance: Option<GitProvenance>,
    pub emit_warnings: bool,
}

impl ScanPipeline {
    pub fn new(paths: Vec<PathBuf>) -> Self {
        Self {
            paths,
            rules_dir: None,
            invariants_dir: None,
            mappings_path: None,
            custom_models_dirs: Vec::new(),
            model_files: Vec::new(),
            contracts: Vec::new(),
            cache_dir: None,
            work_budget: DEFAULT_WORK_BUDGET,
            git_provenance: None,
            emit_warnings: false,
        }
    }

    pub fn with_rules_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.rules_dir = Some(dir.into());
        self
    }

    pub fn with_invariants_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.invariants_dir = Some(dir.into());
        self
    }

    pub fn with_mappings_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.mappings_path = Some(path.into());
        self
    }

    pub fn with_models(
        mut self,
        custom_dirs: Vec<PathBuf>,
        model_files: Vec<PathBuf>,
    ) -> Self {
        self.custom_models_dirs = custom_dirs;
        self.model_files = model_files;
        self
    }

    pub fn with_contracts(mut self, contracts: Vec<ApiContract>) -> Self {
        self.contracts = contracts;
        self
    }

    pub fn with_cache_dir(mut self, cache_dir: Option<PathBuf>) -> Self {
        self.cache_dir = cache_dir;
        self
    }

    pub fn with_work_budget(mut self, work_budget: usize) -> Self {
        self.work_budget = work_budget;
        self
    }

    pub fn with_git_provenance(mut self, git_provenance: Option<GitProvenance>) -> Self {
        self.git_provenance = git_provenance;
        self
    }

    pub fn with_warnings(mut self, emit_warnings: bool) -> Self {
        self.emit_warnings = emit_warnings;
        self
    }

    /// Analyzes an already-parsed slice of `SourceFile`s against `rule_set` and returns
    /// `(findings, coverage_gaps, reused_from_cache, computed_fresh)` with deduplication
    /// and inline comment suppression filtering applied.
    pub fn analyze_source_files(
        source_files: &[SourceFile],
        package_roots: &[PathBuf],
        rule_set: &RuleSet,
        contracts: Option<&[ApiContract]>,
        cache_dir: Option<&Path>,
        in_memory_cache: Option<&mut SummaryMap>,
        work_budget: usize,
    ) -> (Vec<Finding>, Vec<CoverageGapFinding>, usize, usize) {
        let naming_env = crate::engine::naming::build(source_files, package_roots);

        let computation = match in_memory_cache {
            Some(mem_cache) => crate::engine::summary::compute_summaries_in_memory(
                source_files,
                &naming_env,
                rule_set,
                mem_cache,
                work_budget,
                contracts,
            ),
            None => {
                let owned_default_cache_dir;
                let effective_cache_dir: &Path = match cache_dir {
                    Some(dir) => dir,
                    None => {
                        owned_default_cache_dir = crate::engine::summary::default_cache_dir();
                        &owned_default_cache_dir
                    }
                };
                crate::engine::summary::compute_summaries_with_budget(
                    source_files,
                    &naming_env,
                    rule_set,
                    effective_cache_dir,
                    work_budget,
                    contracts,
                )
            }
        };

        let function_index: crate::engine::propagate::FunctionIndex = source_files
            .iter()
            .flat_map(|sf| {
                sf.functions
                    .iter()
                    .map(move |f| ((sf.path.clone(), f.name.clone()), f))
            })
            .collect();
        let class_index = crate::engine::propagate::build_class_index(&function_index);
        let class_hierarchy_index = crate::engine::naming::build_class_hierarchy_index(source_files);
        let class_schema_index = crate::engine::propagate::build_class_schema_index(source_files);

        let world = crate::engine::propagate::WorldIndex::new(rule_set)
            .with_function_index(&function_index)
            .with_summaries(&computation.summaries)
            .with_naming(&naming_env)
            .with_contracts(contracts)
            .with_class_index(&class_index)
            .with_class_hierarchy(&class_hierarchy_index)
            .with_class_schemas(&class_schema_index);

        let mut raw_findings = Vec::new();
        for source_file in source_files {
            raw_findings.extend(crate::engine::invariants::check_invariants_for_file(
                source_file,
                rule_set,
            ));
            if let Ok(file_findings) =
                crate::engine::propagate::propagate_taint_with_world(source_file, &world)
            {
                raw_findings.extend(file_findings);
            }
        }

        let deduped = deduplicate_findings(raw_findings);
        let filtered = filter_suppressed_findings(deduped, source_files);

        (
            filtered,
            computation.coverage_gaps,
            computation.reused_from_cache,
            computation.computed_fresh,
        )
    }

    /// Executes the full scan pipeline from configured paths and rules, returning
    /// `(scan_run, rule_set, package_roots, total_files_count)`.
    pub fn execute(&self) -> Result<(ScanRun, RuleSet, Vec<PathBuf>, usize), String> {
        let rules_dir = self
            .rules_dir
            .as_deref()
            .unwrap_or_else(|| Path::new("rules"));
        let mut rule_set = rules::load_rules(rules_dir)
            .map_err(|e| format!("failed to load detection rules: {e}"))?;

        if let Some(mappings_path) = &self.mappings_path
            && (mappings_path.exists()
                || rules::loader::is_default_mappings_path(mappings_path))
        {
            match rules::load_attack_mappings(mappings_path) {
                Ok(mappings) => {
                    rule_set.attack_mappings = Some(mappings);
                }
                Err(e) => {
                    if self.emit_warnings {
                        eprintln!(
                            "warning: skipping unparseable attack mapping file: {} ({e})",
                            mappings_path.display()
                        );
                    }
                }
            }
        }

        if let Some(invariants_dir) = &self.invariants_dir
            && (invariants_dir.exists()
                || rules::loader::is_default_invariants_path(invariants_dir))
        {
            match rules::load_invariant_rules(invariants_dir) {
                Ok(invs) => {
                    rule_set.invariant_rules = invs;
                }
                Err(e) => {
                    if self.emit_warnings {
                        eprintln!(
                            "warning: skipping unparseable invariant rules dir: {} ({e})",
                            invariants_dir.display()
                        );
                    }
                }
            }
        }

        let package_roots = compute_package_roots(&self.paths);

        match rules::loader::discover_and_load_models(
            &package_roots,
            &self.custom_models_dirs,
            &self.model_files,
        ) {
            Ok(models) => {
                rules::loader::merge_models_into_ruleset(&mut rule_set, models);
            }
            Err(e) => {
                if self.emit_warnings {
                    eprintln!("warning: skipping unparseable framework model pack: {e}");
                }
            }
        }

        let files = collect_source_files(&self.paths);
        let total_files_count = files.len();

        let mut scan_run = ScanRun {
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            git_provenance: self.git_provenance.clone(),
            ..Default::default()
        };

        let mut source_files = Vec::new();
        for file in &files {
            match fs::read_to_string(file) {
                Ok(source) => match ir_parser::parse_file(file, &source) {
                    Ok(source_file) => source_files.push(source_file),
                    Err(e) => {
                        if self.emit_warnings {
                            eprintln!(
                                "warning: skipping unparseable file: {} ({})",
                                file.display(),
                                e.message
                            );
                        }
                        scan_run.errors.push(ScanError {
                            file: file.clone(),
                            reason: e.message,
                        });
                    }
                },
                Err(e) => {
                    if self.emit_warnings {
                        eprintln!("warning: could not read file: {} ({e})", file.display());
                    }
                    scan_run.errors.push(ScanError {
                        file: file.clone(),
                        reason: e.to_string(),
                    });
                }
            }
        }

        let (findings, coverage_gaps, reused_from_cache, computed_fresh) =
            Self::analyze_source_files(
                &source_files,
                &package_roots,
                &rule_set,
                Some(&self.contracts),
                self.cache_dir.as_deref(),
                None,
                self.work_budget,
            );

        if std::env::var("FLOWSCOPE_DEBUG_CACHE").is_ok() {
            eprintln!(
                "debug: {} summaries reused from cache, {} computed fresh",
                reused_from_cache, computed_fresh
            );
        }

        scan_run.findings = findings;
        scan_run.coverage_gaps.extend(coverage_gaps);

        Ok((scan_run, rule_set, package_roots, total_files_count))
    }
}

/// Deduplicates multi-path/multi-caller findings at the same physical `(cwe_id, file, sink_line)`,
/// retaining the finding with the longest `code_flow` trace.
pub fn deduplicate_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut deduped_findings: Vec<Finding> = Vec::new();
    let mut finding_map: HashMap<(String, PathBuf, usize), usize> = HashMap::new();

    for finding in findings {
        let sink_line = finding.code_flow.last().map(|s| s.line).unwrap_or(0);
        let key = (finding.cwe_id.clone(), finding.file.clone(), sink_line);
        if let Some(&existing_idx) = finding_map.get(&key) {
            if finding.code_flow.len() > deduped_findings[existing_idx].code_flow.len() {
                deduped_findings[existing_idx] = finding;
            }
        } else {
            finding_map.insert(key, deduped_findings.len());
            deduped_findings.push(finding);
        }
    }
    deduped_findings
}

/// Filters findings suppressed by inline comments (`# flowscope: ignore`, `// flowscope: ignore`,
/// `# noqa`, `# nosec`) on `sink_line`, `sink_line - 1`, or `sink_line + 1`.
pub fn filter_suppressed_findings(
    mut findings: Vec<Finding>,
    source_files: &[SourceFile],
) -> Vec<Finding> {
    findings.retain(|f| {
        let sink_line = f.code_flow.last().map(|s| s.line).unwrap_or(0);
        let is_suppressed = source_files.iter().any(|sf| {
            if sf.path == f.file || sf.path.file_name() == f.file.file_name() {
                if let Some(rules) = sf.comment_suppressions.get(&sink_line)
                    && rules.iter().any(|r| r == "*" || r == &f.cwe_id)
                {
                    return true;
                }
                if sink_line > 1
                    && let Some(rules) = sf.comment_suppressions.get(&(sink_line - 1))
                    && rules.iter().any(|r| r == "*" || r == &f.cwe_id)
                {
                    return true;
                }
                if let Some(rules) = sf.comment_suppressions.get(&(sink_line + 1))
                    && rules.iter().any(|r| r == "*" || r == &f.cwe_id)
                {
                    return true;
                }
            }
            false
        });
        !is_suppressed
    });
    findings
}

/// Each top-level requested path becomes its own Package Root for import resolution
/// (Phase 4, `specs/007-cross-module-interprocedural-taint`, research.md #1;
/// `contracts/multi-root-resolution-addendum.md`) — a directory path is used as-is; a single bare
/// file's own parent directory is used (mirrors Phase 1-3's existing single-file fallback).
pub fn compute_package_roots(paths: &[PathBuf]) -> Vec<PathBuf> {
    paths
        .iter()
        .map(|p| {
            if p.is_dir() {
                p.clone()
            } else {
                p.parent().map(Path::to_path_buf).unwrap_or_default()
            }
        })
        .collect()
}

/// Expands each requested path into a flat list of supported source files (`.py`, `.js`, `.jsx`,
/// `.mjs`, `.cjs`, `.ts`, `.tsx`, `.go`) in deterministic lexicographical order.
/// A path that doesn't exist is preserved in the output list so it surfaces as a scan error at
/// read time rather than being silently dropped.
pub fn collect_source_files(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for path in paths {
        collect_source_files_into(path, &mut out);
    }
    out
}

/// Legacy alias for [`collect_source_files`].
pub fn collect_python_files(paths: &[PathBuf]) -> Vec<PathBuf> {
    collect_source_files(paths)
}

pub fn is_supported_source_file(path: &Path) -> bool {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        matches!(
            ext,
            "py" | "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "go"
        )
    } else {
        false
    }
}

pub fn is_ignored_directory(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "node_modules"
            | "venv"
            | ".venv"
            | "env"
            | ".env"
            | "vendor"
            | "site-packages"
            | "__pycache__"
            | ".tox"
            | ".mypy_cache"
            | ".pytest_cache"
            | ".turbo"
            | ".next"
            | ".nuxt"
            | "target"
            | "dist"
            | "build"
    )
}

fn collect_source_files_into(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        let Ok(entries) = fs::read_dir(path) else {
            return;
        };
        let mut children: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                if p.is_dir() {
                    !p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(is_ignored_directory)
                } else {
                    true
                }
            })
            .collect();
        children.sort(); // deterministic order (FR-007)
        for child in children {
            collect_source_files_into(&child, out);
        }
    } else if is_supported_source_file(path) {
        out.push(path.to_path_buf());
    } else if !path.exists() {
        out.push(path.to_path_buf()); // surfaced as a read error, not silently dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::dfg::CodeFlowStep;

    fn make_finding(cwe_id: &str, file: &str, lines: &[usize]) -> Finding {
        Finding {
            cwe_id: cwe_id.to_string(),
            message: format!("test finding {cwe_id}"),
            file: PathBuf::from(file),
            function: "handler".to_string(),
            code_flow: lines
                .iter()
                .map(|&line| CodeFlowStep {
                    file: PathBuf::from(file),
                    line,
                    function: "handler".to_string(),
                    message: format!("step at line {line}"),
                })
                .collect(),
            level: "error",
        }
    }

    #[test]
    fn test_deduplicate_findings_prefers_longest_code_flow_at_same_sink_line() {
        let short = make_finding("CWE-078", "app.py", &[10, 20]);
        let long = make_finding("CWE-078", "app.py", &[5, 12, 15, 20]);
        let other_sink = make_finding("CWE-078", "app.py", &[10, 30]);

        let deduped = deduplicate_findings(vec![short, long, other_sink]);
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0].code_flow.len(), 4);
        assert_eq!(deduped[1].code_flow.last().unwrap().line, 30);
    }

    #[test]
    fn test_filter_suppressed_findings_honors_same_prev_and_next_line_suppressions() {
        let f_same = make_finding("CWE-078", "app.py", &[1, 10]);
        let f_prev = make_finding("CWE-089", "app.py", &[1, 20]);
        let f_next = make_finding("CWE-079", "app.py", &[1, 30]);
        let f_kept = make_finding("CWE-022", "app.py", &[1, 40]);

        let mut suppressions = HashMap::new();
        suppressions.insert(10, vec!["CWE-078".to_string()]);
        suppressions.insert(19, vec!["*".to_string()]);
        suppressions.insert(31, vec!["CWE-079".to_string()]);

        let sf = SourceFile {
            path: PathBuf::from("app.py"),
            functions: Vec::new(),
            imports: Vec::new(),
            top_level_stmts: Vec::new(),
            comment_suppressions: suppressions,
            interfaces: Vec::new(),
            class_schemas: Vec::new(),
        };

        let filtered = filter_suppressed_findings(vec![f_same, f_prev, f_next, f_kept], &[sf]);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].cwe_id, "CWE-022");
    }

    #[test]
    fn test_compute_package_roots_and_collect_source_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        let src_dir = root.join("src");
        let ignored_dir = root.join("node_modules");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&ignored_dir).unwrap();

        let py_file = src_dir.join("a.py");
        let go_file = src_dir.join("b.go");
        let ignored_file = ignored_dir.join("ignored.js");
        fs::write(&py_file, "x = 1\n").unwrap();
        fs::write(&go_file, "package main\n").unwrap();
        fs::write(&ignored_file, "const x = 1;\n").unwrap();

        let roots = compute_package_roots(&[root.to_path_buf(), py_file.clone()]);
        assert_eq!(roots, vec![root.to_path_buf(), src_dir.clone()]);

        let collected = collect_source_files(&[root.to_path_buf()]);
        assert_eq!(collected, vec![py_file.clone(), go_file.clone()]);
        assert_eq!(collect_python_files(&[root.to_path_buf()]), collected);
    }

    #[test]
    fn test_scan_pipeline_executes_and_honors_inline_suppressions() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let vuln_py = tmp.path().join("vuln.py");
        fs::write(
            &vuln_py,
            "import os\ndef run(cmd):\n    os.system(cmd)\n\ndef suppressed(cmd):\n    os.system(cmd)  # flowscope: ignore[CWE-078]\n",
        )
        .unwrap();

        let (scan_run, _rules, _roots, total_files) = crate::engine::ScanPipeline::new(vec![vuln_py])
            .with_rules_dir("rules/python")
            .with_invariants_dir("rules/invariants")
            .with_mappings_path("rules/mappings/mitre.json")
            .with_models(Vec::new(), Vec::new())
            .with_contracts(Vec::new())
            .with_cache_dir(Some(tmp.path().to_path_buf()))
            .with_work_budget(DEFAULT_WORK_BUDGET)
            .with_git_provenance(None)
            .with_warnings(false)
            .execute()
            .expect("pipeline should execute");

        assert_eq!(total_files, 1);
        assert_eq!(scan_run.findings.len(), 1);
        assert_eq!(scan_run.findings[0].function, "run");
    }

    #[test]
    fn test_scan_pipeline_standalone_without_on_disk_rules_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();

        let py_file = root.join("app.py");
        fs::write(
            &py_file,
            "import os\ndef run_py(cmd):\n    os.system(cmd)\n",
        )
        .unwrap();

        let ts_file = root.join("app.ts");
        fs::write(
            &ts_file,
            "import { exec } from \"child_process\";\nfunction runTs(req: any) {\n    const cmd = req.query.cmd;\n    exec(cmd);\n}\n",
        )
        .unwrap();

        let go_file = root.join("app.go");
        fs::write(
            &go_file,
            "package main\nimport (\n    \"net/http\"\n    \"os/exec\"\n)\nfunc runGo(w http.ResponseWriter, r *http.Request) {\n    cmd := r.URL.Query().Get(\"cmd\")\n    exec.Command(cmd).Run()\n}\n",
        )
        .unwrap();

        // Point rules_dir, invariants_dir, and mappings_path at non-existent paths under `root`
        // matching the default rule directory structure so ScanPipeline exercises compile-time
        // embedded rule, invariant, and MITRE mapping fallbacks with zero on-disk rule files.
        let missing_rules = root.join("rules");
        let missing_invariants = root.join("rules/invariants");
        let missing_mappings = root.join("rules/mappings/mitre.json");
        assert!(!missing_rules.exists());

        let (scan_run, rule_set, _roots, total_files) =
            crate::engine::ScanPipeline::new(vec![root.to_path_buf()])
                .with_rules_dir(&missing_rules)
                .with_invariants_dir(&missing_invariants)
                .with_mappings_path(&missing_mappings)
                .with_cache_dir(Some(root.join(".cache")))
                .execute()
                .expect("standalone ScanPipeline should succeed via embedded rules");

        assert_eq!(total_files, 3);
        assert!(scan_run.errors.is_empty());
        assert!(rule_set.attack_mappings.is_some());
        assert!(!rule_set.invariant_rules.is_empty());

        let functions: std::collections::BTreeSet<_> = scan_run
            .findings
            .iter()
            .map(|f| f.function.as_str())
            .collect();
        assert!(functions.contains("run_py"), "expected Python finding in {functions:?}");
        assert!(functions.contains("runTs"), "expected TypeScript finding in {functions:?}");
        assert!(functions.contains("runGo"), "expected Go finding in {functions:?}");
    }
}

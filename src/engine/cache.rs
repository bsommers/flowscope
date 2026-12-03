//! Persisted function-summary cache (ADR 0003; `contracts/summary-cache-schema.md`): a single
//! JSON file mapping a version-stable content-hash key to a computed `FunctionSummary`, so a
//! re-scan of an unchanged file reuses prior work instead of recomputing it (FR-010).

use std::collections::HashMap;
use std::fs;
use std::hash::Hasher;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use twox_hash::XxHash64;

use crate::ir::FunctionIr;

use super::model::{CodeFlowStep, FunctionSummary};

/// Bumped from `1` to `2` in Phase 3 (`specs/005-cross-file-interprocedural-taint`,
/// `contracts/summary-cache-schema-addendum.md`) — `compute_key`'s inputs changed (the function's
/// own file path is now hashed too), so a v1-shaped entry's key would never match a newly
/// computed key anyway; bumping the version makes that explicit and lets the loader skip
/// attempting to parse old-shape entries it can't use. Bumped again `2` -> `3` in Phase 23
/// (design spec 3.2): `FunctionSummary` gained `field_sink_paths`/`field_mutation_paths` — an
/// old v2 entry has no such data, and silently treating that as "this method touches no
/// instance state" would be a *wrong* answer (not just a missed cache hit), so v2 entries are
/// invalidated the same way v1's were.
const CACHE_VERSION: u32 = 3;
const DEFAULT_CACHE_DIR: &str = ".flowscope";
const CACHE_FILE_NAME: &str = "summary-cache.json";

/// The cache directory: `FLOWSCOPE_CACHE_DIR` if set, else `.flowscope/` relative to the
/// current working directory — mirroring `FLOWSCOPE_RULES_DIR`'s existing override convention
/// (`src/cli/mod.rs`).
pub fn cache_dir_from_env() -> PathBuf {
    if let Ok(dir) = std::env::var("FLOWSCOPE_CACHE_DIR") {
        return PathBuf::from(dir);
    }
    PathBuf::from(DEFAULT_CACHE_DIR)
}

fn cache_file_path(dir: &Path) -> PathBuf {
    dir.join(CACHE_FILE_NAME)
}

/// research.md #6: a version-stable, non-cryptographic hash (`XxHash64` — not
/// `std::hash::Hasher`'s default, which the standard library explicitly does not guarantee
/// stable across compiler versions) of the function's own parsed shape via
/// `FunctionIr::structural_hash()`, plus `cwe_id`, the function's own file path (Phase 3,
/// research.md #4: without this, two different files' structurally identical functions would
/// collide on the same key), and the already-computed cache keys of every function this one
/// calls (`callee_keys`), so invalidation propagates correctly through callees (constitution
/// Principle V).
#[allow(dead_code)]
pub fn compute_key(
    func: &FunctionIr,
    file: &Path,
    cwe_id: &str,
    callee_keys: &[(String, String)],
) -> String {
    compute_key_with_hash(func.structural_hash(), file, cwe_id, callee_keys)
}

/// Computes a summary cache key from a precomputed `FunctionIr::structural_hash()` `u64` value,
/// avoiding repeated AST hashing across CWEs and SCC convergence passes.
pub fn compute_key_with_hash(
    func_hash: u64,
    file: &Path,
    cwe_id: &str,
    callee_keys: &[(String, String)],
) -> String {
    compute_key_with_context_hash(func_hash, 0, file, cwe_id, callee_keys)
}

/// Computes a summary cache key incorporating both the function's structural hash and a
/// deterministic `context_hash` covering active rules, DTO schemas, and class hierarchy (CHA)
/// implementers so warm rescans invalidate cached summaries whenever cross-file types or rules
/// change.
pub fn compute_key_with_context_hash(
    func_hash: u64,
    context_hash: u64,
    file: &Path,
    cwe_id: &str,
    callee_keys: &[(String, String)],
) -> String {
    let mut hasher = XxHash64::with_seed(0);
    hasher.write(&func_hash.to_le_bytes());
    hasher.write(&context_hash.to_le_bytes());
    hasher.write(cwe_id.as_bytes());
    hasher.write(file.to_string_lossy().as_bytes());
    let mut sorted = callee_keys.to_vec();
    sorted.sort();
    for (name, key) in sorted {
        hasher.write(name.as_bytes());
        hasher.write(key.as_bytes());
    }
    format!("{:016x}", hasher.finish())
}

#[derive(Serialize, Deserialize)]
struct CacheFile {
    cache_version: u32,
    summaries: HashMap<String, StoredSummary>,
}

#[derive(Serialize, Deserialize, Clone)]
struct StoredSummary {
    function_name: String,
    /// Phase 3 (`specs/005-cross-file-interprocedural-taint`): the file that defines this
    /// function, relative to the scan root (`contracts/summary-cache-schema-addendum.md`). Not
    /// itself part of what makes the key unique (the hash already covers that via `compute_key`)
    /// — carried so a human or tool inspecting the cache file directly doesn't have to reverse
    /// the opaque hash to know what an entry is for.
    file: String,
    cwe_id: String,
    param_reaches_sink: HashMap<String, Vec<Vec<StoredStep>>>,
    param_reaches_return: HashMap<String, Vec<StoredStep>>,
    /// Phase 23 (design spec 3.2): the field-keyed analogs of `param_reaches_sink`/
    /// `param_reaches_return` above. `#[serde(default)]` is belt-and-suspenders, not load-bearing
    /// for backward compatibility — `CACHE_VERSION`'s bump already invalidates every pre-Phase-23
    /// entry outright — but costs nothing and avoids a brittle "every field must always be
    /// present" assumption on this schema going forward.
    #[serde(default)]
    field_reaches_sink: HashMap<String, Vec<Vec<StoredStep>>>,
    #[serde(default)]
    field_reaches_mutation: HashMap<String, Vec<StoredStep>>,
}

#[derive(Serialize, Deserialize, Clone)]
struct StoredStep {
    line: usize,
    message: String,
    function: String,
    /// Phase 3 (`specs/005-cross-file-interprocedural-taint`): the file this step occurred in,
    /// relative to the scan root — matches `CodeFlowStep.file`'s Phase 3 extension
    /// (`contracts/summary-cache-schema-addendum.md`).
    file: String,
}

impl From<&CodeFlowStep> for StoredStep {
    fn from(s: &CodeFlowStep) -> Self {
        StoredStep {
            line: s.line,
            message: s.message.clone(),
            function: s.function.clone(),
            file: s.file.display().to_string(),
        }
    }
}

impl From<&StoredStep> for CodeFlowStep {
    fn from(s: &StoredStep) -> Self {
        CodeFlowStep {
            line: s.line,
            message: s.message.clone(),
            function: s.function.clone(),
            file: PathBuf::from(&s.file),
        }
    }
}

/// Loads the persisted cache (`contracts/summary-cache-schema.md`). A missing file, a
/// `cache_version` mismatch, or invalid JSON are all treated identically as a full cache miss
/// (an empty map) — never a load error (ADR 0003: the cache is a performance optimization, not
/// a correctness requirement, so a miss just means recomputing, never a wrong answer).
pub fn load(cache_dir: &Path) -> HashMap<String, FunctionSummary> {
    let path = cache_file_path(cache_dir);
    let Ok(bytes) = fs::read(&path) else {
        return HashMap::new();
    };
    let Ok(file) = serde_json::from_slice::<CacheFile>(&bytes) else {
        return HashMap::new();
    };
    if file.cache_version != CACHE_VERSION {
        return HashMap::new();
    }
    file.summaries
        .into_iter()
        .map(|(key, s)| {
            let field_sink_paths: HashMap<String, Vec<Vec<CodeFlowStep>>> = s
                .field_reaches_sink
                .into_iter()
                .map(|(p, paths)| {
                    (
                        p,
                        paths
                            .iter()
                            .map(|path| path.iter().map(CodeFlowStep::from).collect())
                            .collect(),
                    )
                })
                .collect();
            let field_mutation_paths: HashMap<String, Vec<CodeFlowStep>> = s
                .field_reaches_mutation
                .into_iter()
                .map(|(p, path)| (p, path.iter().map(CodeFlowStep::from).collect()))
                .collect();
            let summary = FunctionSummary {
                function_name: s.function_name,
                file: PathBuf::from(&s.file),
                cwe_id: s.cwe_id,
                param_sink_paths: s
                    .param_reaches_sink
                    .into_iter()
                    .map(|(p, paths)| {
                        (
                            p,
                            paths
                                .iter()
                                .map(|path| path.iter().map(CodeFlowStep::from).collect())
                                .collect(),
                        )
                    })
                    .collect(),
                param_return_path: s
                    .param_reaches_return
                    .into_iter()
                    .map(|(p, path)| (p, path.iter().map(CodeFlowStep::from).collect()))
                    .collect(),
                cache_key: key.clone(),
                instance_state_in: field_sink_paths.keys().cloned().collect(),
                instance_state_out: field_mutation_paths.keys().cloned().collect(),
                field_sink_paths,
                field_mutation_paths,
            };
            (key, summary)
        })
        .collect()
}

/// Rewrites the cache file in full (`contracts/summary-cache-schema.md`) with every summary
/// computed or reused during this scan — entries irrelevant to the current scan's function set
/// are dropped, per the schema's write behavior. Write failures are non-fatal — logged to
/// stderr, exactly like Phase 1's existing non-fatal file warnings (ADR 0003).
pub fn save(cache_dir: &Path, summaries: &HashMap<(PathBuf, String, String), FunctionSummary>) {
    let stored: HashMap<String, StoredSummary> = summaries
        .values()
        .filter(|s| !s.cache_key.is_empty())
        .map(|s| {
            (
                s.cache_key.clone(),
                StoredSummary {
                    function_name: s.function_name.clone(),
                    file: s.file.display().to_string(),
                    cwe_id: s.cwe_id.clone(),
                    param_reaches_sink: s
                        .param_sink_paths
                        .iter()
                        .map(|(p, paths)| {
                            (
                                p.clone(),
                                paths
                                    .iter()
                                    .map(|path| path.iter().map(StoredStep::from).collect())
                                    .collect(),
                            )
                        })
                        .collect(),
                    param_reaches_return: s
                        .param_return_path
                        .iter()
                        .map(|(p, path)| (p.clone(), path.iter().map(StoredStep::from).collect()))
                        .collect(),
                    field_reaches_sink: s
                        .field_sink_paths
                        .iter()
                        .map(|(f, paths)| {
                            (
                                f.clone(),
                                paths
                                    .iter()
                                    .map(|path| path.iter().map(StoredStep::from).collect())
                                    .collect(),
                            )
                        })
                        .collect(),
                    field_reaches_mutation: s
                        .field_mutation_paths
                        .iter()
                        .map(|(f, path)| (f.clone(), path.iter().map(StoredStep::from).collect()))
                        .collect(),
                },
            )
        })
        .collect();
    let file = CacheFile {
        cache_version: CACHE_VERSION,
        summaries: stored,
    };
    if let Err(e) = fs::create_dir_all(cache_dir) {
        eprintln!(
            "warning: could not create cache directory {}: {e}",
            cache_dir.display()
        );
        return;
    }
    match serde_json::to_string_pretty(&file) {
        Ok(json) => {
            if let Err(e) = fs::write(cache_file_path(cache_dir), json) {
                eprintln!("warning: could not write summary cache: {e}");
            }
        }
        Err(e) => eprintln!("warning: could not serialize summary cache: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::Stmt;

    fn func(name: &str) -> FunctionIr {
        FunctionIr {
            name: name.to_string(),
            parameters: vec!["x".to_string()],
            param_types: vec![None],
            body: vec![Stmt::Other { line: 1, nested: vec![] }],
            start_line: 1,
            decorators: Vec::new(),
            is_servicer_method: false,
            class_bases: Vec::new(),
            route_info: None,
            class_name: None,
            receiver_var: None,
            visibility: crate::ir::Visibility::Public,
        }
    }

    #[test]
    fn identical_input_yields_identical_key() {
        let f = func("helper");
        let k1 = compute_key(&f, Path::new("a.py"), "CWE-078", &[]);
        let k2 = compute_key(&f, Path::new("a.py"), "CWE-078", &[]);
        assert_eq!(k1, k2);
    }

    #[test]
    fn different_cwe_yields_different_key() {
        let f = func("helper");
        assert_ne!(
            compute_key(&f, Path::new("a.py"), "CWE-078", &[]),
            compute_key(&f, Path::new("a.py"), "CWE-089", &[])
        );
    }

    #[test]
    fn different_callee_key_changes_the_caller_key() {
        let f = func("caller");
        let a = compute_key(
            &f,
            Path::new("a.py"),
            "CWE-078",
            &[("helper".to_string(), "aaa".to_string())],
        );
        let b = compute_key(
            &f,
            Path::new("a.py"),
            "CWE-078",
            &[("helper".to_string(), "bbb".to_string())],
        );
        assert_ne!(a, b);
    }

    #[test]
    fn different_file_path_changes_the_key_even_for_a_structurally_identical_function() {
        // Phase 3 (specs/005-cross-file-interprocedural-taint, research.md #4): two different
        // files defining a byte-for-byte identical function must not collide on the same cache
        // key, since the cached entry's stored path templates embed each step's file.
        let f = func("helper");
        let a = compute_key(&f, Path::new("pkg_a/utils.py"), "CWE-078", &[]);
        let b = compute_key(&f, Path::new("pkg_b/utils.py"), "CWE-078", &[]);
        assert_ne!(a, b);
    }

    #[test]
    fn stored_summaries_for_different_files_do_not_cross_contaminate_path_templates() {
        // Phase 3 (specs/005-cross-file-interprocedural-taint, research.md #4): a full save/load
        // round trip must keep two different files' structurally identical functions' stored
        // path templates distinct — reusing one's cached template to answer for the other would
        // silently mislabel steps even though the underlying facts are correct.
        let dir = std::env::temp_dir().join("flowscope-cache-test-no-cross-contamination");
        let _ = fs::remove_dir_all(&dir);

        let step_a = CodeFlowStep {
            line: 1,
            message: "sink: a".to_string(),
            function: "helper".to_string(),
            file: PathBuf::from("pkg_a/utils.py"),
        };
        let step_b = CodeFlowStep {
            line: 1,
            message: "sink: b".to_string(),
            function: "helper".to_string(),
            file: PathBuf::from("pkg_b/utils.py"),
        };

        let key_a = compute_key(&func("helper"), Path::new("pkg_a/utils.py"), "CWE-078", &[]);
        let key_b = compute_key(&func("helper"), Path::new("pkg_b/utils.py"), "CWE-078", &[]);
        assert_ne!(key_a, key_b);

        let mut summaries: HashMap<(PathBuf, String, String), FunctionSummary> = HashMap::new();
        summaries.insert(
            (
                PathBuf::from("pkg_a/utils.py"),
                "helper".to_string(),
                "CWE-078".to_string(),
            ),
            FunctionSummary {
                function_name: "helper".to_string(),
                file: PathBuf::from("pkg_a/utils.py"),
                cwe_id: "CWE-078".to_string(),
                param_sink_paths: HashMap::from([("x".to_string(), vec![vec![step_a]])]),
                cache_key: key_a.clone(),
                ..Default::default()
            },
        );
        summaries.insert(
            (
                PathBuf::from("pkg_b/utils.py"),
                "helper".to_string(),
                "CWE-078".to_string(),
            ),
            FunctionSummary {
                function_name: "helper".to_string(),
                file: PathBuf::from("pkg_b/utils.py"),
                cwe_id: "CWE-078".to_string(),
                param_sink_paths: HashMap::from([("x".to_string(), vec![vec![step_b]])]),
                cache_key: key_b.clone(),
                ..Default::default()
            },
        );

        save(&dir, &summaries);
        let loaded = load(&dir);

        let loaded_a = loaded.get(&key_a).expect("key_a entry present");
        let loaded_b = loaded.get(&key_b).expect("key_b entry present");
        assert_eq!(
            loaded_a.param_sink_paths["x"][0][0].file,
            PathBuf::from("pkg_a/utils.py")
        );
        assert_eq!(
            loaded_b.param_sink_paths["x"][0][0].file,
            PathBuf::from("pkg_b/utils.py")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_cache_file_is_a_clean_miss() {
        let dir = std::env::temp_dir().join("flowscope-cache-test-missing");
        let _ = fs::remove_dir_all(&dir);
        assert!(load(&dir).is_empty());
    }

    #[test]
    fn corrupt_cache_file_is_a_clean_miss_not_an_error() {
        let dir = std::env::temp_dir().join("flowscope-cache-test-corrupt");
        fs::create_dir_all(&dir).unwrap();
        fs::write(cache_file_path(&dir), b"not json").unwrap();
        assert!(load(&dir).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn version_mismatch_is_a_clean_miss() {
        let dir = std::env::temp_dir().join("flowscope-cache-test-version");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            cache_file_path(&dir),
            br#"{"cache_version": 999, "summaries": {}}"#,
        )
        .unwrap();
        assert!(load(&dir).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}

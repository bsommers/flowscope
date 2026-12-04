//! Opt-in semantic detectors for authorization-family CWEs (LLM-04, Phase 12).
//!
//! Uses bounded per-function slices from `remediation::context` and the disk cache
//! from `llm::cache`. Never runs during `flowscope scan`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::engine::pipeline::collect_source_files;
use crate::ir::parser::parse_file_lenient;
use crate::remediation::context::{detect_language, extract_function_slice};
use crate::remediation::provider::TextCompleter;
use crate::report::cwe_name;
use crate::sarif::model::{
    ArtifactLocation, CodeFlow, Driver, Location, Message, PhysicalLocation, Region,
    ReportingDescriptor, ReportingDescriptorProperties, Run, SarifDocument, SarifResult,
    ThreadFlow, ThreadFlowLocation, Tool,
};

use super::cache::{CacheKey, DiskCache};
use super::extract_json_object;

/// Authorization-family CWEs covered by the Phase 12 semantic detector.
pub const AUTH_FAMILY_CWES: &[&str] = &[
    "CWE-862", "CWE-863", "CWE-306", "CWE-287", "CWE-269", "CWE-352", "CWE-276",
];

const MAX_SLICE_LINES: usize = 60;
const SARIF_SCHEMA_URL: &str =
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticFinding {
    pub cwe_id: String,
    pub file: PathBuf,
    pub function: String,
    pub line: usize,
    pub message: String,
    pub rationale: String,
    pub model: String,
    pub prompt_version: String,
    pub cache_key: String,
    pub from_cache: bool,
}

pub struct SemanticRequest<'a> {
    pub paths: &'a [PathBuf],
    pub completer: &'a dyn TextCompleter,
    pub cache: &'a DiskCache,
    pub prompt_version: &'a str,
    pub cwes: Option<&'a [String]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticOutcome {
    pub findings: Vec<SemanticFinding>,
    pub files_scanned: usize,
    pub slices_analyzed: usize,
    pub cache_hits: usize,
}

#[derive(Serialize, Deserialize)]
struct StoredSemanticItem {
    cwe_id: String,
    line: usize,
    message: String,
    #[serde(default)]
    rationale: String,
}

#[derive(Serialize, Deserialize)]
struct StoredSemanticResponse {
    #[serde(default)]
    findings: Vec<StoredSemanticItem>,
}

/// Runs cached semantic authorization-family detection over slices built with `context.rs`.
pub fn detect_semantic_auth(req: &SemanticRequest<'_>) -> Result<SemanticOutcome, String> {
    let active_cwes = resolve_active_cwes(req.cwes)?;
    let active_set: BTreeSet<&str> = active_cwes.iter().map(String::as_str).collect();
    let active_joined = active_cwes.join(",");

    let mut files = collect_source_files(req.paths);
    files.sort();
    files.dedup();
    if files.is_empty() {
        return Err("no supported source files found in requested paths".to_string());
    }

    let mut findings = Vec::new();
    let mut seen: BTreeSet<(PathBuf, String, usize)> = BTreeSet::new();
    let mut slices_analyzed = 0usize;
    let mut cache_hits = 0usize;

    for file in &files {
        let source = fs::read_to_string(file)
            .map_err(|e| format!("reading {} for semantic analysis: {e}", file.display()))?;
        let parsed = parse_file_lenient(file, &source)
            .map_err(|e| format!("parsing {}: {}", file.display(), e.message))?;
        let language = detect_language(file);
        let slices = build_file_slices(file, &source, &parsed.functions);

        for (func_name, slice) in slices {
            if slice.end_line < slice.start_line || is_trivial_stub(&slice.content) {
                continue;
            }
            slices_analyzed += 1;
            let numbered = format_numbered_slice(slice.start_line, &slice.content);
            let key = CacheKey {
                kind: "semantic".to_string(),
                finding: format!("auth:{language}:{func_name}:{active_joined}"),
                code_context: numbered.clone(),
                model: req.completer.model_id().to_string(),
                prompt_version: req.prompt_version.to_string(),
            };
            let digest = key.digest();

            let (stored, from_cache) = if let Some(body) = req.cache.get(&key)? {
                cache_hits += 1;
                (decode_semantic_response(&body)?, true)
            } else {
                let prompt = build_semantic_prompt(
                    &language,
                    &func_name,
                    &active_cwes,
                    &numbered,
                    req.prompt_version,
                );
                let raw = req.completer.complete(&prompt)?;
                let parsed_resp = decode_semantic_response(&raw)?;
                let canonical = serde_json::to_string(&parsed_resp).map_err(|e| e.to_string())?;
                req.cache.put(&key, &canonical)?;
                (parsed_resp, false)
            };

            for item in stored.findings {
                let normalized_cwe = normalize_cwe(&item.cwe_id);
                if !active_set.contains(normalized_cwe.as_str()) {
                    continue;
                }
                let line = if item.line >= slice.start_line && item.line <= slice.end_line {
                    item.line
                } else {
                    slice.start_line
                };
                if !seen.insert((file.clone(), normalized_cwe.clone(), line)) {
                    continue;
                }
                findings.push(SemanticFinding {
                    cwe_id: normalized_cwe,
                    file: file.clone(),
                    function: func_name.clone(),
                    line,
                    message: clamp_single_line(&item.message),
                    rationale: clamp_single_line(&item.rationale),
                    model: key.model.clone(),
                    prompt_version: req.prompt_version.to_string(),
                    cache_key: digest.clone(),
                    from_cache,
                });
            }
        }
    }

    Ok(SemanticOutcome {
        findings,
        files_scanned: files.len(),
        slices_analyzed,
        cache_hits,
    })
}

/// Serializes semantic detection findings into SARIF v2.1.0 with `flowscope.llmSemantic` properties.
pub fn semantic_outcome_to_sarif(outcome: &SemanticOutcome, tool_version: &str) -> SarifDocument {
    let mut driver_rules: BTreeMap<String, ReportingDescriptor> = BTreeMap::new();
    let mut results = Vec::with_capacity(outcome.findings.len());

    for finding in &outcome.findings {
        driver_rules
            .entry(finding.cwe_id.clone())
            .or_insert_with(|| ReportingDescriptor {
                id: finding.cwe_id.clone(),
                name: finding.cwe_id.to_lowercase(),
                short_description: Message {
                    text: cwe_name(&finding.cwe_id).to_string(),
                },
                relationships: None,
                properties: Some(ReportingDescriptorProperties {
                    tags: vec![
                        "security".to_string(),
                        finding.cwe_id.clone(),
                        "llm-semantic".to_string(),
                    ],
                }),
            });

        let uri = finding.file.display().to_string();
        let mut props = serde_json::Map::new();
        props.insert(
            "flowscope.llmSemantic".to_string(),
            json!({
                "detector": "auth-semantic",
                "rationale": finding.rationale,
                "model": finding.model,
                "promptVersion": finding.prompt_version,
                "cacheKey": finding.cache_key,
                "fromCache": finding.from_cache,
            }),
        );

        results.push(SarifResult {
            rule_id: finding.cwe_id.clone(),
            level: "warning".to_string(),
            message: Message {
                text: format!("{} (in function '{}')", finding.message, finding.function),
            },
            locations: vec![Location {
                physical_location: PhysicalLocation {
                    artifact_location: ArtifactLocation { uri: uri.clone() },
                    region: Region {
                        start_line: finding.line,
                    },
                },
                message: None,
            }],
            taxa: Vec::new(),
            code_flows: vec![CodeFlow {
                thread_flows: vec![ThreadFlow {
                    locations: vec![ThreadFlowLocation {
                        location: Location {
                            physical_location: PhysicalLocation {
                                artifact_location: ArtifactLocation { uri },
                                region: Region {
                                    start_line: finding.line,
                                },
                            },
                            message: Some(Message {
                                text: format!(
                                    "Semantic authorization finding in '{}'",
                                    finding.function
                                ),
                            }),
                        },
                    }],
                }],
            }],
            properties: Some(props),
        });
    }

    SarifDocument {
        schema: SARIF_SCHEMA_URL.to_string(),
        version: "2.1.0".to_string(),
        runs: vec![Run {
            tool: Tool {
                driver: Driver {
                    name: "flowscope".to_string(),
                    version: tool_version.to_string(),
                    rules: driver_rules.into_values().collect(),
                    supported_taxonomies: Vec::new(),
                },
            },
            taxonomies: Vec::new(),
            results,
            invocations: Vec::new(),
            version_control_provenance: Vec::new(),
        }],
    }
}

fn resolve_active_cwes(requested: Option<&[String]>) -> Result<Vec<String>, String> {
    match requested {
        None => Ok(AUTH_FAMILY_CWES.iter().map(|s| (*s).to_string()).collect()),
        Some(items) => {
            if items.is_empty() {
                return Err("at least one authorization-family CWE is required".to_string());
            }
            let mut out = Vec::new();
            for raw in items {
                let norm = normalize_cwe(raw);
                if !AUTH_FAMILY_CWES.contains(&norm.as_str()) {
                    return Err(format!(
                        "unsupported semantic auth CWE '{raw}' (supported: {})",
                        AUTH_FAMILY_CWES.join(", ")
                    ));
                }
                if !out.contains(&norm) {
                    out.push(norm);
                }
            }
            Ok(out)
        }
    }
}

fn build_file_slices(
    file: &std::path::Path,
    source: &str,
    functions: &[crate::ir::FunctionIr],
) -> Vec<(String, crate::remediation::context::FileCodeSlice)> {
    if functions.is_empty() {
        let total = source.lines().count().clamp(1, MAX_SLICE_LINES);
        return vec![(
            "<module>".to_string(),
            extract_function_slice(file, source, "<module>", 1, total),
        )];
    }

    let mut ordered: Vec<&crate::ir::FunctionIr> = functions.iter().collect();
    ordered.sort_by_key(|f| f.start_line);
    let total_lines = source.lines().count();

    let mut slices = Vec::with_capacity(ordered.len());
    for (idx, func) in ordered.iter().enumerate() {
        let next_start = ordered
            .get(idx + 1)
            .map(|next| next.start_line)
            .unwrap_or(total_lines + 1);
        let span = next_start
            .saturating_sub(func.start_line)
            .clamp(1, MAX_SLICE_LINES);
        slices.push((
            func.name.clone(),
            extract_function_slice(file, source, &func.name, func.start_line, span),
        ));
    }
    slices
}

fn is_trivial_stub(content: &str) -> bool {
    let mut non_header = content
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("//"));
    match non_header.next() {
        None => true,
        Some(first) => {
            non_header.next().is_none()
                && matches!(
                    first,
                    "pass" | "..." | "return" | "return None" | "return False" | "return True"
                )
        }
    }
}

fn format_numbered_slice(start_line: usize, content: &str) -> String {
    content
        .lines()
        .enumerate()
        .map(|(i, line)| format!("{}: {line}", start_line + i))
        .collect::<Vec<_>>()
        .join("\n")
}

fn build_semantic_prompt(
    language: &str,
    function_name: &str,
    cwes: &[String],
    numbered_slice: &str,
    prompt_version: &str,
) -> String {
    format!(
        "TASK: SEMANTIC_AUTH_DETECT\n\
         prompt-version: {prompt_version}\n\
         LANGUAGE: {language}\n\
         FUNCTION: {function_name}\n\
         TARGET_CWES: {cwes_joined}\n\
         DEFINITIONS:\n\
         - CWE-862: Missing Authorization (sensitive state change or access without checking user permissions/role)\n\
         - CWE-863: Incorrect Authorization (flawed authorization check, e.g. wrong role/owner comparison or bypassable check)\n\
         - CWE-306: Missing Authentication for Critical Function (critical action reachable without verifying authenticated session/identity)\n\
         - CWE-287: Improper Authentication (weak/bypassable auth check, e.g. non-constant-time token compare, missing verification, hardcoded bypass)\n\
         - CWE-269: Improper Privilege Management (privilege escalation or failing to drop/enforce least privilege before executing task)\n\
         - CWE-352: Cross-Site Request Forgery (state-changing operation without CSRF token validation)\n\
         - CWE-276: Incorrect Default Permissions (creating/changing files/dirs with overly permissive mode like 0o777/0o666 or world-writable permissions)\n\
         RULES:\n\
         - Return {{\"findings\":[]}} if the function is safe or properly enforces the required check (role/owner check, valid/admin session check, CSRF token check, hmac.compare_digest, privilege drop check, or restrictive permissions like 0o600).\n\
         - Report only CWEs in TARGET_CWES using 1-based line numbers shown in CODE_SLICE.\n\
         - Respond with JSON only: {{\"findings\":[{{\"cwe_id\":\"CWE-XXX\",\"line\":1,\"message\":\"...\",\"rationale\":\"...\"}}]}}\n\
         CODE_SLICE:\n\
         {numbered_slice}",
        cwes_joined = cwes.join(", ")
    )
}

fn decode_semantic_response(raw: &str) -> Result<StoredSemanticResponse, String> {
    let cleaned = extract_json_object(raw);
    let mut parsed: StoredSemanticResponse = serde_json::from_str(cleaned)
        .map_err(|e| format!("semantic response is not the expected JSON: {e}"))?;
    for item in &mut parsed.findings {
        item.cwe_id = normalize_cwe(&item.cwe_id);
        item.message = clamp_single_line(&item.message);
        item.rationale = clamp_single_line(&item.rationale);
    }
    Ok(parsed)
}

fn normalize_cwe(raw: &str) -> String {
    let upper = raw.trim().to_ascii_uppercase();
    if let Some(digits) = upper.strip_prefix("CWE-") {
        if let Ok(num) = digits.parse::<u32>() {
            return format!("CWE-{num:03}");
        }
        return upper;
    }
    if let Ok(num) = upper.parse::<u32>() {
        return format!("CWE-{num:03}");
    }
    upper
}

fn clamp_single_line(text: &str) -> String {
    let flat = text.replace(['\n', '\r'], " ").trim().to_string();
    if flat.chars().count() > 500 {
        flat.chars().take(500).collect()
    } else {
        flat
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    struct ScriptedSemantic {
        model: String,
        hits: AtomicUsize,
        body: String,
        fail: bool,
    }

    impl TextCompleter for ScriptedSemantic {
        fn provider_name(&self) -> &str {
            "scripted"
        }
        fn model_id(&self) -> &str {
            &self.model
        }
        fn complete(&self, _prompt: &str) -> Result<String, String> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err("offline".to_string());
            }
            Ok(self.body.clone())
        }
    }

    #[test]
    fn semantic_detector_caches_filters_cwe_and_emits_sarif() {
        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join("handler.py");
        fs::write(
            &src_path,
            "def delete_account(user, target_id):\n    store_delete(target_id)\n",
        )
        .unwrap();
        let cache = DiskCache::open(dir.path().join("cache")).unwrap();
        let completer = ScriptedSemantic {
            model: "qwen".to_string(),
            hits: AtomicUsize::new(0),
            body: r#"Here is the analysis:
```json
{"findings":[
  {"cwe_id":"CWE-862","line":2,"message":"Missing authorization check","rationale":"deletes target account without checking role"},
  {"cwe_id":"CWE-089","line":2,"message":"Out of scope CWE","rationale":"should be dropped"}
]}
```"#
            .to_string(),
            fail: false,
        };

        let req = SemanticRequest {
            paths: std::slice::from_ref(&src_path),
            completer: &completer,
            cache: &cache,
            prompt_version: "semantic-v1",
            cwes: None,
        };
        let first = detect_semantic_auth(&req).unwrap();
        let second = detect_semantic_auth(&req).unwrap();

        assert_eq!(completer.hits.load(Ordering::SeqCst), 1);
        assert_eq!(first.findings.len(), 1);
        assert_eq!(first.findings[0].cwe_id, "CWE-862");
        assert!(!first.findings[0].from_cache);
        assert_eq!(second.findings.len(), 1);
        assert!(second.findings[0].from_cache);
        assert_eq!(second.cache_hits, 1);

        let sarif = semantic_outcome_to_sarif(&second, "0.4.6");
        let val = serde_json::to_value(&sarif).unwrap();
        let meta = &val["runs"][0]["results"][0]["properties"]["flowscope.llmSemantic"];
        assert_eq!(meta["detector"], "auth-semantic");
        assert_eq!(meta["model"], "qwen");
        assert_eq!(meta["fromCache"], true);
        assert!(!meta["cacheKey"].as_str().unwrap().is_empty());
    }

    #[test]
    fn failed_semantic_request_is_not_cached_and_model_change_misses() {
        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join("auth.py");
        fs::write(
            &src_path,
            "def login(a, b):\n    return a == b\n",
        )
        .unwrap();
        let cache = DiskCache::open(dir.path().join("cache")).unwrap();
        let failing = ScriptedSemantic {
            model: "m1".to_string(),
            hits: AtomicUsize::new(0),
            body: String::new(),
            fail: true,
        };
        let req_fail = SemanticRequest {
            paths: std::slice::from_ref(&src_path),
            completer: &failing,
            cache: &cache,
            prompt_version: "semantic-v1",
            cwes: None,
        };
        assert!(detect_semantic_auth(&req_fail).is_err());
        assert!(detect_semantic_auth(&req_fail).is_err());
        assert_eq!(failing.hits.load(Ordering::SeqCst), 2);

        let m2 = ScriptedSemantic {
            model: "m2".to_string(),
            hits: AtomicUsize::new(0),
            body: r#"{"findings":[{"cwe_id":"CWE-287","line":2,"message":"Non-constant-time compare","rationale":"timing leak"}]}"#.to_string(),
            fail: false,
        };
        let res_v1 = detect_semantic_auth(&SemanticRequest {
            paths: std::slice::from_ref(&src_path),
            completer: &m2,
            cache: &cache,
            prompt_version: "semantic-v1",
            cwes: None,
        })
        .unwrap();
        let res_v2 = detect_semantic_auth(&SemanticRequest {
            paths: std::slice::from_ref(&src_path),
            completer: &m2,
            cache: &cache,
            prompt_version: "semantic-v2",
            cwes: None,
        })
        .unwrap();
        assert_eq!(m2.hits.load(Ordering::SeqCst), 2);
        assert_eq!(res_v1.findings.len(), 1);
        assert_eq!(res_v2.findings.len(), 1);
        assert_ne!(res_v1.findings[0].cache_key, res_v2.findings[0].cache_key);
    }
}

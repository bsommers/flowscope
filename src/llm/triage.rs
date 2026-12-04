//! Annotate-only false-positive triage pass over SARIF v2.1.0 (LLM-05, Phase 12).
//!
//! Never deletes, drops, or filters findings out of SARIF. Every result is
//! preserved verbatim and annotated under `properties["flowscope.llmTriage"]`
//! with `verdict`, `rationale`, `model`, `promptVersion`, `cacheKey`, and
//! `fromCache`.

use std::path::Path;

use serde_json::{Value, json};

use crate::remediation::context::extract_sarif_result_slice;
use crate::remediation::provider::TextCompleter;

use super::cache::{CacheKey, DiskCache};
use super::verdict::decode_stored;

const TRIAGE_SLICE_RADIUS: usize = 15;
const TRIAGE_CONTEXT_CAP: usize = 32 * 1024;

pub struct TriageRequest<'a> {
    pub sarif_doc: &'a Value,
    pub source_root: &'a Path,
    pub completer: &'a dyn TextCompleter,
    pub cache: &'a DiskCache,
    pub prompt_version: &'a str,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TriageOutcome {
    pub sarif_doc: Value,
    pub total_results: usize,
    pub true_positives: usize,
    pub false_positives: usize,
    pub uncertain: usize,
    pub cache_hits: usize,
}

/// Annotates every SARIF result in `req.sarif_doc` with an LLM triage verdict without deleting any finding.
pub fn triage_sarif(req: &TriageRequest<'_>) -> Result<TriageOutcome, String> {
    let mut out = req.sarif_doc.clone();
    let runs = out
        .get_mut("runs")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| "SARIF document missing runs array".to_string())?;

    let mut total_results = 0usize;
    let mut true_positives = 0usize;
    let mut false_positives = 0usize;
    let mut uncertain = 0usize;
    let mut cache_hits = 0usize;

    for run in runs {
        let Some(results) = run.get_mut("results").and_then(Value::as_array_mut) else {
            continue;
        };
        for result in results {
            total_results += 1;
            let rule_id = result
                .get("ruleId")
                .and_then(Value::as_str)
                .unwrap_or("UNKNOWN");
            let message_text = result
                .pointer("/message/text")
                .and_then(Value::as_str)
                .unwrap_or("");
            let uri = result
                .pointer("/locations/0/physicalLocation/artifactLocation/uri")
                .and_then(Value::as_str)
                .unwrap_or("");
            let start_line = result
                .pointer("/locations/0/physicalLocation/region/startLine")
                .and_then(Value::as_u64)
                .unwrap_or(1) as usize;

            let finding_key = format!("{rule_id}:{uri}:{start_line}");
            let code_context = build_triage_context(
                req.source_root,
                uri,
                start_line,
                rule_id,
                message_text,
                result,
            );

            let key = CacheKey {
                kind: "triage".to_string(),
                finding: finding_key.clone(),
                code_context: code_context.clone(),
                model: req.completer.model_id().to_string(),
                prompt_version: req.prompt_version.to_string(),
            };
            let digest = key.digest();

            let (stored, from_cache) = if let Some(body) = req.cache.get(&key)? {
                cache_hits += 1;
                (decode_stored(&body)?, true)
            } else {
                let prompt = build_triage_prompt(
                    rule_id,
                    message_text,
                    start_line,
                    &code_context,
                    req.prompt_version,
                );
                let raw = req.completer.complete(&prompt)?;
                let parsed = decode_stored(&raw)?;
                let canonical = serde_json::to_string(&parsed).map_err(|e| e.to_string())?;
                req.cache.put(&key, &canonical)?;
                (parsed, false)
            };

            match stored.verdict.as_str() {
                "true_positive" => true_positives += 1,
                "false_positive" => false_positives += 1,
                _ => uncertain += 1,
            }

            annotate_result(
                result,
                json!({
                    "verdict": stored.verdict,
                    "rationale": stored.rationale,
                    "model": key.model,
                    "promptVersion": req.prompt_version,
                    "cacheKey": digest,
                    "fromCache": from_cache,
                }),
            );
        }
    }

    Ok(TriageOutcome {
        sarif_doc: out,
        total_results,
        true_positives,
        false_positives,
        uncertain,
        cache_hits,
    })
}

fn annotate_result(result: &mut Value, annotation: Value) {
    let Some(obj) = result.as_object_mut() else {
        return;
    };
    let props = obj
        .entry("properties")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if let Some(map) = props.as_object_mut() {
        map.insert("flowscope.llmTriage".to_string(), annotation);
    }
}

fn build_triage_context(
    source_root: &Path,
    uri: &str,
    start_line: usize,
    rule_id: &str,
    message_text: &str,
    result: &Value,
) -> String {
    let mut ctx = String::new();
    ctx.push_str(&format!("RULE: {rule_id}\nMESSAGE: {message_text}\n"));

    if let Some(steps) = result
        .pointer("/codeFlows/0/threadFlows/0/locations")
        .and_then(Value::as_array)
        && !steps.is_empty()
    {
        ctx.push_str("DATAFLOW_STEPS:\n");
        for (idx, step) in steps.iter().enumerate() {
            let s_uri = step
                .pointer("/location/physicalLocation/artifactLocation/uri")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let s_line = step
                .pointer("/location/physicalLocation/region/startLine")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let s_msg = step
                .pointer("/location/message/text")
                .and_then(Value::as_str)
                .unwrap_or("");
            ctx.push_str(&format!("  {}. {s_uri}:{s_line} {s_msg}\n", idx + 1));
        }
    }

    let rel = uri.strip_prefix("./").unwrap_or(uri);
    if !rel.is_empty() {
        let full_path = source_root.join(rel);
        if let Ok(slice) = extract_sarif_result_slice(&full_path, start_line, TRIAGE_SLICE_RADIUS, None)
            && !slice.content.is_empty()
        {
            ctx.push_str(&format!(
                "CODE_SLICE ({} lines {}-{}):\n",
                rel, slice.start_line, slice.end_line
            ));
            for (idx, line) in slice.content.lines().enumerate() {
                ctx.push_str(&format!("{}: {line}\n", slice.start_line + idx));
            }
        }
    }

    if ctx.len() > TRIAGE_CONTEXT_CAP {
        let mut end = TRIAGE_CONTEXT_CAP;
        while end > 0 && !ctx.is_char_boundary(end) {
            end -= 1;
        }
        ctx.truncate(end);
    }
    ctx
}

fn build_triage_prompt(
    rule_id: &str,
    message_text: &str,
    start_line: usize,
    code_context: &str,
    prompt_version: &str,
) -> String {
    format!(
        "TASK: TRIAGE_FP\n\
         prompt-version: {prompt_version}\n\
         RULE_ID: {rule_id}\n\
         SINK_LINE: {start_line}\n\
         ALERT: {message_text}\n\
         GUIDANCE:\n\
         - Classify as \"true_positive\" if untrusted/external input or caller parameter reaches a dangerous sink without effective validation/sanitization.\n\
         - Classify as \"false_positive\" if the sink is safe (e.g., spawn/execFile with static binary + argument array and no shell:true, path validated/contained before use, constant/trusted literal input, or already sanitized prior to sink).\n\
         - Classify as \"uncertain\" only when context is genuinely insufficient.\n\
         Respond with JSON only: {{\"verdict\":\"true_positive\"|\"false_positive\"|\"uncertain\",\"rationale\":\"...\"}}\n\
         CONTEXT:\n\
         {code_context}"
    )
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    struct ScriptedTriage {
        model: String,
        hits: AtomicUsize,
        body: String,
        fail: bool,
    }

    impl TextCompleter for ScriptedTriage {
        fn provider_name(&self) -> &str {
            "scripted"
        }
        fn model_id(&self) -> &str {
            &self.model
        }
        fn complete(&self, _prompt: &str) -> Result<String, String> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err("network down".to_string());
            }
            Ok(self.body.clone())
        }
    }

    fn sample_sarif() -> Value {
        json!({
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "flowscope", "version": "0.4.6", "rules": []}},
                "results": [
                    {
                        "ruleId": "CWE-078",
                        "level": "error",
                        "message": {"text": "spawn executes process"},
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": {"uri": "app.js"},
                                "region": {"startLine": 2}
                            }
                        }],
                        "properties": {"existing": "keep-me"}
                    },
                    {
                        "ruleId": "CWE-078",
                        "level": "error",
                        "message": {"text": "exec executes shell command"},
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": {"uri": "app.js"},
                                "region": {"startLine": 5}
                            }
                        }]
                    }
                ]
            }]
        })
    }

    #[test]
    fn triage_annotates_without_deleting_and_caches_results() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("app.js"),
            "function safeRun(x) {\n  spawn('adb', [x]);\n}\nfunction unsafeRun(x) {\n  exec('adb ' + x);\n}\n",
        )
        .unwrap();
        let cache = DiskCache::open(dir.path().join("cache")).unwrap();
        let completer = ScriptedTriage {
            model: "qwen".to_string(),
            hits: AtomicUsize::new(0),
            body: r#"{"verdict":"false_positive","rationale":"safe spawn args"}"#.to_string(),
            fail: false,
        };
        let sarif = sample_sarif();
        let req = TriageRequest {
            sarif_doc: &sarif,
            source_root: dir.path(),
            completer: &completer,
            cache: &cache,
            prompt_version: "triage-v1",
        };
        let first = triage_sarif(&req).unwrap();
        assert_eq!(first.total_results, 2);
        assert_eq!(first.false_positives, 2);
        assert_eq!(completer.hits.load(Ordering::SeqCst), 2);

        let results = first.sarif_doc["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2, "triage must never delete findings");
        assert_eq!(results[0]["properties"]["existing"], "keep-me");
        let meta = &results[0]["properties"]["flowscope.llmTriage"];
        assert_eq!(meta["verdict"], "false_positive");
        assert_eq!(meta["model"], "qwen");
        assert_eq!(meta["promptVersion"], "triage-v1");
        assert_eq!(meta["fromCache"], false);
        assert!(!meta["cacheKey"].as_str().unwrap().is_empty());

        let second = triage_sarif(&req).unwrap();
        assert_eq!(completer.hits.load(Ordering::SeqCst), 2);
        assert_eq!(second.cache_hits, 2);
        assert_eq!(
            second.sarif_doc["runs"][0]["results"][0]["properties"]["flowscope.llmTriage"]
                ["fromCache"],
            true
        );
    }

    #[test]
    fn failed_triage_request_is_not_cached() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("app.js"), "exec(x);\n").unwrap();
        let cache = DiskCache::open(dir.path().join("cache")).unwrap();
        let failing = ScriptedTriage {
            model: "qwen".to_string(),
            hits: AtomicUsize::new(0),
            body: String::new(),
            fail: true,
        };
        let sarif = sample_sarif();
        let req = TriageRequest {
            sarif_doc: &sarif,
            source_root: dir.path(),
            completer: &failing,
            cache: &cache,
            prompt_version: "triage-v1",
        };
        assert!(triage_sarif(&req).is_err());
        assert!(triage_sarif(&req).is_err());
        assert_eq!(failing.hits.load(Ordering::SeqCst), 2);
    }
}

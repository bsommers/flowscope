//! One cached verdict request. The completer runs only on a cache miss.

use serde::{Deserialize, Serialize};

use crate::remediation::provider::TextCompleter;

use super::cache::{CacheKey, DiskCache};
use super::extract_json_object;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub label: String,
    pub rationale: String,
    pub model: String,
    pub prompt_version: String,
    pub cache_key: String,
    pub from_cache: bool,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct StoredVerdict {
    pub(crate) verdict: String,
    pub(crate) rationale: String,
}

pub fn request_verdict(
    completer: &dyn TextCompleter,
    cache: &DiskCache,
    finding: &str,
    code_context: &str,
    prompt_version: &str,
) -> Result<Verdict, String> {
    if finding.trim().is_empty() {
        return Err("finding is empty".to_string());
    }
    let key = CacheKey {
        kind: "verdict".to_string(),
        finding: finding.to_string(),
        code_context: code_context.to_string(),
        model: completer.model_id().to_string(),
        prompt_version: prompt_version.to_string(),
    };
    let digest = key.digest();
    if let Some(body) = cache.get(&key)? {
        let stored = decode_stored(&body)?;
        return Ok(verdict_from(
            stored,
            &key.model,
            prompt_version,
            &digest,
            true,
        ));
    }
    let prompt = format!(
        "TASK: VERDICT\nprompt-version: {prompt_version}\nFINDING:\n{finding}\nCODE_CONTEXT:\n{code_context}\n\
         Respond with JSON only: {{\"verdict\":\"true_positive\"|\"false_positive\"|\"uncertain\",\"rationale\":\"...\"}}"
    );
    let raw = completer.complete(&prompt)?;
    let stored = decode_stored(&raw)?;
    let body = serde_json::to_string(&stored).map_err(|e| e.to_string())?;
    cache.put(&key, &body)?;
    Ok(verdict_from(
        stored,
        &key.model,
        prompt_version,
        &digest,
        false,
    ))
}

pub(crate) fn decode_stored(raw: &str) -> Result<StoredVerdict, String> {
    let cleaned = extract_json_object(raw);
    let parsed: StoredVerdict = serde_json::from_str(cleaned)
        .map_err(|e| format!("verdict response is not the expected JSON: {e}"))?;
    match parsed.verdict.as_str() {
        "true_positive" | "false_positive" | "uncertain" => {}
        other => {
            return Err(format!(
                "verdict label '{other}' is not true_positive, false_positive, or uncertain"
            ));
        }
    }
    let rationale = parsed.rationale.replace(['\n', '\r'], " ");
    let rationale = if rationale.chars().count() > 500 {
        rationale.chars().take(500).collect()
    } else {
        rationale
    };
    Ok(StoredVerdict {
        verdict: parsed.verdict,
        rationale,
    })
}

fn verdict_from(
    stored: StoredVerdict,
    model: &str,
    prompt_version: &str,
    digest: &str,
    from_cache: bool,
) -> Verdict {
    Verdict {
        label: stored.verdict,
        rationale: stored.rationale,
        model: model.to_string(),
        prompt_version: prompt_version.to_string(),
        cache_key: digest.to_string(),
        from_cache,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::remediation::provider::TextCompleter;

    struct Scripted {
        model: String,
        hits: AtomicUsize,
        body: String,
        fail: bool,
    }

    impl TextCompleter for Scripted {
        fn provider_name(&self) -> &str {
            "scripted"
        }
        fn model_id(&self) -> &str {
            &self.model
        }
        fn complete(&self, _prompt: &str) -> Result<String, String> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            if self.fail {
                return Err("network unavailable".to_string());
            }
            Ok(self.body.clone())
        }
    }

    #[test]
    fn repeat_request_is_served_from_cache_without_calling_the_completer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = DiskCache::open(dir.path()).expect("cache");
        let completer = Scripted {
            model: "llama3".to_string(),
            hits: AtomicUsize::new(0),
            body: r#"{"verdict":"true_positive","rationale":"sink is reachable"}"#.to_string(),
            fail: false,
        };
        let first = request_verdict(
            &completer,
            &cache,
            "CWE-089:app.py:4",
            "cursor.execute(user)",
            "verdict-v1",
        )
        .expect("first");
        let second = request_verdict(
            &completer,
            &cache,
            "CWE-089:app.py:4",
            "cursor.execute(user)",
            "verdict-v1",
        )
        .expect("second");
        assert_eq!(completer.hits.load(Ordering::SeqCst), 1);
        assert!(!first.from_cache);
        assert!(second.from_cache);
        assert_eq!(first.label, second.label);
        assert_eq!(first.rationale, second.rationale);
        assert_eq!(first.cache_key, second.cache_key);
    }

    #[test]
    fn changing_the_model_or_prompt_version_misses_the_cache() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = DiskCache::open(dir.path()).expect("cache");
        let first_model = Scripted {
            model: "llama3".to_string(),
            hits: AtomicUsize::new(0),
            body: r#"{"verdict":"uncertain","rationale":"one"}"#.to_string(),
            fail: false,
        };
        let second_model = Scripted {
            model: "llama3.1".to_string(),
            hits: AtomicUsize::new(0),
            body: r#"{"verdict":"false_positive","rationale":"two"}"#.to_string(),
            fail: false,
        };
        request_verdict(&first_model, &cache, "f", "ctx", "verdict-v1").unwrap();
        request_verdict(&first_model, &cache, "f", "ctx", "verdict-v2").unwrap();
        let changed = request_verdict(&second_model, &cache, "f", "ctx", "verdict-v1").unwrap();
        assert_eq!(first_model.hits.load(Ordering::SeqCst), 2);
        assert_eq!(second_model.hits.load(Ordering::SeqCst), 1);
        assert_eq!(changed.label, "false_positive");
        assert!(!changed.from_cache);
    }

    #[test]
    fn a_failed_request_is_not_cached() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = DiskCache::open(dir.path()).expect("cache");
        let completer = Scripted {
            model: "llama3".to_string(),
            hits: AtomicUsize::new(0),
            body: String::new(),
            fail: true,
        };
        assert!(request_verdict(&completer, &cache, "f", "ctx", "verdict-v1").is_err());
        assert!(request_verdict(&completer, &cache, "f", "ctx", "verdict-v1").is_err());
        assert_eq!(completer.hits.load(Ordering::SeqCst), 2);
    }
}

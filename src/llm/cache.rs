//! Disk cache for LLM verdicts and mined specs.
//!
//! The key is the finding, the code context, the model id, and the prompt
//! version. A repeat lookup returns the stored body and does not call the
//! completer. Changing the model or the prompt version is a different key.

use std::fs;
use std::hash::Hasher;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use twox_hash::XxHash64;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheKey {
    pub kind: String,
    pub finding: String,
    pub code_context: String,
    pub model: String,
    pub prompt_version: String,
}

impl CacheKey {
    pub fn digest(&self) -> String {
        let bytes = serde_json::to_vec(self).expect("cache key is a plain struct");
        let mut hasher = XxHash64::with_seed(0);
        hasher.write(&bytes);
        format!("{:016x}", hasher.finish())
    }
}

#[derive(Serialize, Deserialize)]
struct Entry {
    kind: String,
    finding: String,
    code_context: String,
    model: String,
    prompt_version: String,
    body: String,
}

pub struct DiskCache {
    dir: PathBuf,
}

impl DiskCache {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, String> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
        Ok(Self { dir })
    }

    pub fn from_env() -> Result<Self, String> {
        let dir = match std::env::var("FLOWSCOPE_LLM_CACHE_DIR") {
            Ok(value) if !value.is_empty() => PathBuf::from(value),
            _ => PathBuf::from(".flowscope").join("llm-cache"),
        };
        Self::open(dir)
    }

    pub fn get(&self, key: &CacheKey) -> Result<Option<String>, String> {
        let path = self.path_for(key);
        if !path.exists() {
            return Ok(None);
        }
        let text =
            fs::read_to_string(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
        let entry: Entry = match serde_json::from_str(&text) {
            Ok(entry) => entry,
            Err(_) => return Ok(None),
        };
        let stored = CacheKey {
            kind: entry.kind,
            finding: entry.finding,
            code_context: entry.code_context,
            model: entry.model,
            prompt_version: entry.prompt_version,
        };
        if stored != *key {
            return Ok(None);
        }
        Ok(Some(entry.body))
    }

    pub fn put(&self, key: &CacheKey, body: &str) -> Result<(), String> {
        let path = self.path_for(key);
        let entry = Entry {
            kind: key.kind.clone(),
            finding: key.finding.clone(),
            code_context: key.code_context.clone(),
            model: key.model.clone(),
            prompt_version: key.prompt_version.clone(),
            body: body.to_string(),
        };
        let bytes = serde_json::to_vec_pretty(&entry).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, bytes).map_err(|e| format!("writing {}: {e}", tmp.display()))?;
        fs::rename(&tmp, &path).map_err(|e| format!("replacing {}: {e}", path.display()))?;
        Ok(())
    }

    fn path_for(&self, key: &CacheKey) -> PathBuf {
        self.dir.join(format!("{}.json", key.digest()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(model: &str, version: &str) -> CacheKey {
        CacheKey {
            kind: "verdict".to_string(),
            finding: "CWE-089:app.py:3".to_string(),
            code_context: "cursor.execute(user)".to_string(),
            model: model.to_string(),
            prompt_version: version.to_string(),
        }
    }

    #[test]
    fn model_or_prompt_version_change_is_a_different_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = DiskCache::open(dir.path()).expect("cache");
        let original = key("llama3", "verdict-v1");
        cache.put(&original, "same").expect("put");
        assert_eq!(cache.get(&original).unwrap().as_deref(), Some("same"));
        assert_eq!(cache.get(&key("other", "verdict-v1")).unwrap(), None);
        assert_eq!(cache.get(&key("llama3", "verdict-v2")).unwrap(), None);
    }
}
